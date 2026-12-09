/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render_net - the network, onion, mempool status and peer latency
 * human terminal cards (tools/command/cli_render_net.c) and their chain
 * wiring in cli_render_status.c. Pipes stay canonical JSON.
 * make t-fast-exact ONLY=cli_render,cli_render_net
 */

#include "test/test_core.h"

#include "command/cli_render.h"
#include "command/cli_render_priv.h"
#include "json/json.h"

#include <string.h>

/* -- fixtures ---------------------------------------------------------- */

#define NET_DOC(data) \
    "{\"schema\":\"zcl.result.v1\",\"command\":\"core.network.status\"," \
    "\"ok\":true,\"data_schema\":\"zcl.network_status.v1\",\"data\":{" data "}}"

/* The live healthy reply, machine telemetry included (relayfee notation,
 * service bitmask, _page) so the test proves none of it reaches the card. */
static const char NET_HEALTHY[] = NET_DOC("\"connections\":8,\"inbound_connections\":3,\"outbound_connections\":5,"
    "\"zclassic23_peers\":5,\"legacy_compatible_peers\":3,\"advertised_subver\":\"/ZClassic23:0.1.0(src:2dfcad61108c)/\","
    "\"subversion\":\"/ZClassic23:0.1.0/\",\"listening\":true,\"localaddresses\":[{\"address\":\"203.0.113.7\",\"port\":8233,"
    "\"score\":1}],\"relayfee\":1e-06,\"localservices\":1033,\"_page\":{\"view\":\"normal\",\"truncated\":false}");

static const char NET_SINGULAR[] = NET_DOC("\"connections\":1,\"inbound_connections\":0,\"outbound_connections\":1,"
    "\"zclassic23_peers\":1,\"legacy_compatible_peers\":0,\"advertised_subver\":\"/ZClassic23:0.1.0/\","
    "\"subversion\":\"\",\"listening\":false,\"localaddresses\":[]");

/* No advertised subver: the plain subversion answers, and a listener without a published address says enabled. */
static const char NET_LISTENING[] = NET_DOC("\"connections\":2,\"inbound_connections\":0,\"outbound_connections\":2,"
    "\"zclassic23_peers\":2,\"legacy_compatible_peers\":0,\"advertised_subver\":\"\",\"subversion\":\"/MagicBean:2.0.9/\","
    "\"listening\":true,\"localaddresses\":[]");

/* Listening, but the first local address carries no usable port. */
static const char NET_NO_PORT[] = NET_DOC("\"connections\":2,\"inbound_connections\":1,\"outbound_connections\":1,"
    "\"zclassic23_peers\":0,\"legacy_compatible_peers\":2,\"advertised_subver\":\"/ZClassic23:0.1.0/\","
    "\"listening\":true,\"localaddresses\":[{\"address\":\"192.0.2.9\",\"port\":0,\"score\":1}]");

static const char NET_INJECT[] = NET_DOC("\"connections\":1,\"inbound_connections\":1,\"outbound_connections\":0,"
    "\"zclassic23_peers\":1,\"legacy_compatible_peers\":0,\"advertised_subver\":\"/Z\\u001bC:\\u0007x/\","
    "\"listening\":false,\"localaddresses\":[]");

#define ONION_DOC(data) \
    "{\"schema\":\"zcl.result.v1\",\"command\":\"core.network.onion.status\"," \
    "\"ok\":true,\"data_schema\":\"zcl.onion_status.v1\",\"data\":{" data "}}"

/* A v3 onion hostname: 56 base32 characters plus ".onion". */
#define ONION_ADDR \
    "motlbjlm" "aaaaaaaa" "aaaaaaaa" "aaaaaaaa" \
    "aaaaaaaa" "aaaaaaaa" "aaaaaaaa" ".onion"
static const char ONION_READY[] = ONION_DOC("\"bootstrap_state\":\"ready\",\"tor_enabled\":true,\"tor_requested\":true,"
    "\"tor_ready\":true,\"dial_ready\":true,\"onion_service_ready\":true,\"p2p_publish_ready\":true,"
    "\"onion_address\":\"" ONION_ADDR "\",\"outbound_streams\":{\"schema\":\"zcl.onion_stream_stages.v1\","
    "\"semantics\":\"monotonic process-lifetime counters\",\"dial_started\":9,\"circuit_ready\":5,"
    "\"bridge_up\":2,\"peers_answered\":4},\"_page\":{\"view\":\"normal\",\"truncated\":false}");

/* Every service says ready, but dialing does not: the card must not. */
static const char ONION_DEGRADED[] = ONION_DOC("\"bootstrap_state\":\"ready\",\"tor_enabled\":true,\"tor_requested\":true,"
    "\"tor_ready\":true,\"dial_ready\":false,\"onion_service_ready\":true,\"p2p_publish_ready\":true,"
    "\"onion_address\":\"" ONION_ADDR "\",\"outbound_streams\":{\"dial_started\":3,\"circuit_ready\":1,"
    "\"bridge_up\":1,\"peers_answered\":0}");

static const char ONION_STARTING[] = ONION_DOC("\"bootstrap_state\":\"starting\",\"tor_enabled\":false,"
    "\"tor_requested\":true,\"onion_address\":\"\"");

/* No bootstrap_state at all: the headline falls back to "starting". */
static const char ONION_NO_STATE[] = ONION_DOC("\"tor_enabled\":true,\"tor_requested\":true,\"onion_address\":\"\"");

static const char ONION_INJECT[] = ONION_DOC("\"bootstrap_state\":\"re\\u001bady\",\"tor_enabled\":true,"
    "\"tor_requested\":true,\"onion_address\":\"\"");

#define MEMPOOL_DOC(data) \
    "{\"schema\":\"zcl.result.v1\",\"command\":\"core.chain.mempool.status\"," \
    "\"ok\":true,\"data_schema\":\"zcl.mempool_status.v1\",\"data\":{" data "}}"
static const char MEMPOOL_LIVE[] = MEMPOOL_DOC("\"size\":12,\"bytes\":34000,\"added_total\":45,"
    "\"removed_direct_total\":2,\"removed_for_block_total\":30,\"removed_for_branch_total\":1,"
    "\"cleared_total\":2,\"_page\":{\"view\":\"normal\",\"truncated\":false}");
static const char MEMPOOL_EMPTY[] = MEMPOOL_DOC("\"size\":0,\"bytes\":0,\"added_total\":0,\"removed_direct_total\":0,"
    "\"removed_for_block_total\":0,\"removed_for_branch_total\":0,\"cleared_total\":0");
static const char MEMPOOL_ONE[] = MEMPOOL_DOC("\"size\":1,\"bytes\":300,\"added_total\":1,\"removed_direct_total\":0,"
    "\"removed_for_block_total\":0,\"removed_for_branch_total\":0,\"cleared_total\":0");

#define PEERS_DOC(data) \
    "{\"schema\":\"zcl.result.v1\",\"command\":\"core.network.peers.latency\"," \
    "\"ok\":true,\"data_schema\":\"zcl.peer_latency.v1\",\"data\":{" data "}}"

/* The live reply: two measured peers, machine telemetry included (peer_id,
 * raw version, _page) so the test proves none of it reaches the card.
 * 103.47499999999999 is the classic double artifact: the card must print
 * 103.5ms, never the noise. ping_ms 12 is a whole number. */
static const char PEERS_LIVE[] = PEERS_DOC(
    "\"items\":["
    "{\"peer_id\":3,\"addr\":\"203.0.113.7:8233\",\"inbound\":true,"
    "\"ping_ms\":101.2,\"min_ping_ms\":7.3,\"avg_latency_ms\":103.47499999999999,"
    "\"version\":170100,\"subver\":\"/ZClassic23:0.1.0/\"},"
    "{\"peer_id\":9,\"addr\":\"192.0.2.44:8233\",\"inbound\":false,"
    "\"ping_ms\":12,\"min_ping_ms\":null,\"avg_latency_ms\":12.26,"
    "\"version\":170100,\"subver\":\"/MagicBean:2.0.9/\"}],"
    "\"_page\":{\"view\":\"normal\",\"truncated\":false}");

/* One peer, nothing measured: nulls read "-" everywhere. */
static const char PEERS_NULL[] = PEERS_DOC(
    "\"items\":[{\"peer_id\":1,\"addr\":\"198.51.100.3:8233\",\"inbound\":true,"
    "\"ping_ms\":null,\"min_ping_ms\":null,\"avg_latency_ms\":null,"
    "\"version\":170100,\"subver\":\"/ZClassic23:0.1.0/\"}]");

/* Unmeasured and unusable latencies: nulls, a negative ping, a minimum
 * too wide for its column (123456.7ms), and an empty client string. */
static const char PEERS_ODD[] = PEERS_DOC(
    "\"items\":["
    "{\"peer_id\":4,\"addr\":\"198.51.100.9:8233\",\"inbound\":true,"
    "\"ping_ms\":null,\"min_ping_ms\":null,\"avg_latency_ms\":null,"
    "\"version\":170100,\"subver\":\"\"},"
    "{\"peer_id\":5,\"addr\":\"198.51.100.10:8233\",\"inbound\":false,"
    "\"ping_ms\":-5,\"min_ping_ms\":123456.7,\"avg_latency_ms\":null,"
    "\"version\":170100,\"subver\":\"/MagicBean:2.0.9/\"}]");

static const char PEERS_EMPTY[] = PEERS_DOC(
    "\"items\":[],\"_page\":{\"view\":\"normal\",\"truncated\":false}");

/* A client string wider than the 80-column client column: clipped with
 * an ellipsis, never overflowing the terminal. */
static const char PEERS_CLIP[] = PEERS_DOC(
    "\"items\":[{\"peer_id\":2,\"addr\":\"203.0.113.7:8233\",\"inbound\":true,"
    "\"ping_ms\":101.2,\"min_ping_ms\":7.3,\"avg_latency_ms\":103.47499999999999,"
    "\"version\":170100,\"subver\":\"/ZClassic23:0.1.0(src:2dfcad61108c)/\"}]");

/* Control bytes in the client string: sanitized to '?', no ESC. */
static const char PEERS_INJECT[] = PEERS_DOC(
    "\"items\":[{\"peer_id\":1,\"addr\":\"203.0.113.9:8233\",\"inbound\":false,"
    "\"ping_ms\":3.5,\"min_ping_ms\":null,\"avg_latency_ms\":null,"
    "\"version\":170100,\"subver\":\"/Mag\\u001bic\\u0007:2/\"}]");

/* A latency document with n one-line peers, ping exactly (i+100).5 so
 * every row is measured and the row cap alone decides the footer. */
static void peers_doc_n(char *doc, size_t cap, size_t n)
{
    size_t used = (size_t)snprintf(doc, cap,
        "{\"schema\":\"zcl.result.v1\",\"command\":\"core.network.peers.latency\","
        "\"ok\":true,\"data_schema\":\"zcl.peer_latency.v1\",\"data\":{\"items\":[");

    for (size_t i = 0; i < n && used + 2u < cap; i++) {
        int w = snprintf(doc + used, cap - used,
            "%s{\"peer_id\":%zu,\"addr\":\"10.0.0.%zu:8233\",\"inbound\":true,"
            "\"ping_ms\":%zu.5,\"min_ping_ms\":null,\"avg_latency_ms\":null,"
            "\"version\":170100,\"subver\":\"/S%zu/\"}",
            i ? "," : "", i, i + 1, i + 100, i);
        if (w < 0)
            break;
        used += (size_t)w;
        if (used >= cap)
            used = cap - 1u;
    }
    (void)snprintf(doc + used, cap - used, "]}}");
}

/* -- helpers ----------------------------------------------------------- */

typedef size_t (*net_render_fn)(const struct json_value *,
                                const struct zcl_cli_render_env *,
                                char *, size_t);

/* Render one fabricated document through one card; 0 on any refusal. */
static size_t net_card(const char *doc, net_render_fn render, bool human,
                       bool ansi, int width, char *out, size_t cap)
{
    struct json_value root;
    struct zcl_cli_render_env e = {
        .human = human, .ansi = ansi, .width = width, .max_rows = 24,
    };
    size_t n;
    if (!json_read(&root, doc, strlen(doc)))
        return 0;
    n = render(&root, &e, out, cap);
    json_free(&root);
    return n;
}

/* Delete ANSI CSI sequences from a rendered card, in place. */
static void net_strip_ansi(char *s)
{
    char *w = s;
    for (const char *r = s; *r;) {
        if (*r == '\033' && r[1] == '[') {
            r += 2;
            while (*r && (*r < 0x40 || *r > 0x7e))
                r++;
            if (*r)
                r++;
            continue;
        }
        *w++ = *r++;
    }
    *w = '\0';
}

/* Every byte is a newline or printable ASCII. */
static int net_plain_ascii(const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        if (*p != '\n' && (*p < 0x20u || *p > 0x7eu))
            return 0;
    return 1;
}

/* No rendered line exceeds the terminal width. */
static int net_lines_fit(const char *s, int width)
{
    for (const char *p = s; *p;) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        if ((int)n > width)
            return 0;
        if (!nl)
            break;
        p = nl + 1;
    }
    return 1;
}

/* Join one wrapped value back onto its row: a continuation line starts
 * with a newline and 14 spaces (the value column). */
static void net_unwrap14(char *s)
{
    char *w = s;
    const char *cont = "\n              ";
    for (const char *r = s; *r;) {
        if (*r == '\n' && strncmp(r, cont, 15) == 0) {
            r += 15;
            continue;
        }
        *w++ = *r++;
    }
    *w = '\0';
}

/* How many times needle occurs in s: the row-count probe for tables. */
static size_t net_count(const char *s, const char *needle)
{
    size_t n = 0;

    for (const char *p = s; (p = strstr(p, needle)) != NULL; p++)
        n++;
    return n;
}

/* -- the three cards -------------------------------------------------- */

static int test_net_cards(void)
{
    int failures = 0;
    static const char net_want[] =
        "Network: 8 peers (3 in, 5 out)\n  clients     5 Z23, 3 legacy\n"
        "  node        /ZClassic23:0.1.0(src:2dfcad61108c)/\n  listen      203.0.113.7:8233\n"
        "next: z23 core network peers list\n";
    static const char net_one[] =
        "Network: 1 peer (0 in, 1 out)\n  clients     1 Z23, 0 legacy\n  node        /ZClassic23:0.1.0/\n"
        "  listen      off\nnext: z23 core network peers list\n";
    static const char net_enabled[] =
        "Network: 2 peers (0 in, 2 out)\n  clients     2 Z23, 0 legacy\n  node        /MagicBean:2.0.9/\n"
        "  listen      enabled\nnext: z23 core network peers list\n";
    static const char net_narrow[] =
        "Network: 8 peers (3 in, 5 out)\n  clients     5 Z23, 3 legacy\n"
        "  node        /ZClassic23:0.1.0(src:2dfc\n              ad61108c)/\n  listen      203.0.113.7:8233\n"
        "next: z23 core network peers list\n";
    static const char onion_ready[] =
        "Tor onion: ready\n  address     " ONION_ADDR "\n  routing     outbound ready, P2P published\n"
        "  streams     2 bridges up (5 circuits, 9 dials)\nnext: z23 core network status\n";
    static const char onion_degraded[] =
        "Tor onion: degraded\n  address     " ONION_ADDR "\n  routing     outbound waiting, P2P published\n"
        "  streams     1 bridges up (1 circuits, 3 dials)\nnext: z23 core network status\n";
    static const char mem_live[] =
        "Mempool: 12 pending transactions (34000 bytes)\n  activity    45 added, 30 mined, 5 removed\n"
        "next: z23 core chain tip\n";
    static const char mem_empty[] =
        "Mempool: empty (0 pending transactions)\n"
        "  activity    0 added, 0 mined, 0 removed\nnext: z23 core chain tip\n";
    static const char mem_one[] =
        "Mempool: 1 pending transaction (300 bytes)\n"
        "  activity    1 added, 0 mined, 0 removed\nnext: z23 core chain tip\n";
    char out[4096];
    size_t n;
    TEST("the cards render their facts and hide machine telemetry") {
        n = net_card(NET_HEALTHY, zcl_cli_render_network_status, true,
                     false, 80, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, net_want);
        ASSERT(net_plain_ascii(out));
        ASSERT(net_lines_fit(out, 80));
        ASSERT(strstr(out, "relayfee") == NULL);
        ASSERT(strstr(out, "localservices") == NULL);
        ASSERT(strstr(out, "_page") == NULL);
        ASSERT(strstr(out, "e-06") == NULL);
        n = net_card(NET_SINGULAR, zcl_cli_render_network_status, true,
                     false, 80, out, sizeof(out));
        ASSERT_STR_EQ(out, net_one);
        n = net_card(NET_LISTENING, zcl_cli_render_network_status, true,
                     false, 80, out, sizeof(out));
        ASSERT_STR_EQ(out, net_enabled);
        ASSERT(net_card(NET_NO_PORT, zcl_cli_render_network_status, true,
                        false, 80, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "  listen      enabled\n") != NULL);
        n = net_card(NET_HEALTHY, zcl_cli_render_network_status, true,
                     false, 40, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, net_narrow);
        ASSERT(net_lines_fit(out, 40));
        n = net_card(NET_INJECT, zcl_cli_render_network_status, true,
                     false, 80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "  node        /Z?C:?x/\n") != NULL);
        ASSERT(strchr(out, '\033') == NULL);
        n = net_card(NET_HEALTHY, zcl_cli_render_network_status, true,
                     true, 80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mNetwork: 8 peers (3 in, 5 out)\033[0m")
               != NULL);
        net_strip_ansi(out);
        ASSERT_STR_EQ(out, net_want);

        ASSERT_EQ(strlen(ONION_ADDR), 62u);
        n = net_card(ONION_READY, zcl_cli_render_onion_status, true,
                     false, 80, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, onion_ready);
        ASSERT(strstr(out, "semantics") == NULL);
        n = net_card(ONION_DEGRADED, zcl_cli_render_onion_status, true,
                     false, 80, out, sizeof(out));
        ASSERT_STR_EQ(out, onion_degraded);
        n = net_card(ONION_STARTING, zcl_cli_render_onion_status, true,
                     false, 80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "Tor onion: starting\n") != NULL);
        ASSERT(strstr(out, "  routing     outbound waiting, P2P pending\n")
               != NULL);
        ASSERT(strstr(out, "  address     ") == NULL);
        ASSERT(strstr(out, "  streams     ") == NULL);
        n = net_card(ONION_NO_STATE, zcl_cli_render_onion_status, true,
                     false, 80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "Tor onion: starting\n") != NULL);
        n = net_card(ONION_INJECT, zcl_cli_render_onion_status, true,
                     false, 80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "Tor onion: re?ady\n") != NULL);
        ASSERT(strchr(out, '\033') == NULL);
        n = net_card(ONION_READY, zcl_cli_render_onion_status, true, true,
                     80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mTor onion: ready\033[0m") != NULL);
        net_strip_ansi(out);
        ASSERT_STR_EQ(out, onion_ready);
        n = net_card(ONION_READY, zcl_cli_render_onion_status, true,
                     false, 60, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(net_lines_fit(out, 60));
        net_unwrap14(out);
        ASSERT(strstr(out, ONION_ADDR) != NULL);

        n = net_card(MEMPOOL_LIVE, zcl_cli_render_mempool_status, true,
                     false, 80, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, mem_live);
        n = net_card(MEMPOOL_EMPTY, zcl_cli_render_mempool_status, true,
                     false, 80, out, sizeof(out));
        ASSERT_STR_EQ(out, mem_empty);
        n = net_card(MEMPOOL_ONE, zcl_cli_render_mempool_status, true,
                     false, 80, out, sizeof(out));
        ASSERT_STR_EQ(out, mem_one);
        n = net_card(MEMPOOL_LIVE, zcl_cli_render_mempool_status, true,
                     true, 80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mMempool: 12 pending transactions "
               "(34000 bytes)\033[0m") != NULL);
        net_strip_ansi(out);
        ASSERT_STR_EQ(out, mem_live);
        ASSERT(net_plain_ascii(out));
        PASS();
    } _test_next:;
    return failures;
}

/* -- refusals and dispatch ------------------------------------------- */

static int test_net_gates(void)
{
    int failures = 0;
    static const char error_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":false,\"data_schema\":"
        "\"zcl.network_status.v1\",\"data\":{\"connections\":1}}";
    static const char wrong_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":"
        "\"zcl.chain_tip.v1\",\"data\":{\"connections\":1}}";
    static const char array_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":"
        "\"zcl.onion_status.v1\",\"data\":[]}";
    static const char nodata_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":"
        "\"zcl.mempool_status.v1\"}";
    static const char noschema_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{\"size\":1}}";
    static const char tip_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":"
        "\"zcl.chain_tip.v1\",\"data\":{\"height\":1,\"hash\":\"00\"}}";
    static const struct {
        const char *doc;
        net_render_fn render;
        const char *path, *needle;
    } cases[] = {
        { NET_HEALTHY, zcl_cli_render_network_status, "core.network.status", "Network: 8 peers" },
        { ONION_READY, zcl_cli_render_onion_status, "core.network.onion.status", "Tor onion: ready" },
        { MEMPOOL_LIVE, zcl_cli_render_mempool_status, "core.chain.mempool.status", "Mempool: 12 pending" },
    };
    char out[4096];
    char direct[4096];
    char big[64];
    struct json_value root;
    struct zcl_cli_render_env human = {
        .human = true, .ansi = false, .width = 80, .max_rows = 24,
    };
    struct zcl_cli_render_env machine = human;

    machine.human = false;
    TEST("machines, foreign shapes, short buffers, and the doc wiring") {
        memset(out, 'Q', sizeof(out));
        ASSERT(json_read(&root, NET_HEALTHY, strlen(NET_HEALTHY)));
        ASSERT(zcl_cli_render_network_status(&root, &machine, out,
                                             sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(zcl_cli_render_network_status(NULL, &human, out,
                                            sizeof(out)) == 0);
        ASSERT(zcl_cli_render_onion_status(&root, NULL, out,
                                          sizeof(out)) == 0);
        ASSERT(zcl_cli_render_mempool_status(&root, &human, NULL,
                                            sizeof(out)) == 0);
        ASSERT(zcl_cli_render_mempool_status(&root, &human, out, 0) == 0);
        ASSERT(out[0] == 'Q');
        json_free(&root);
        ASSERT(net_card(error_doc, zcl_cli_render_network_status, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(net_card(wrong_doc, zcl_cli_render_network_status, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(net_card(array_doc, zcl_cli_render_onion_status, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(net_card(nodata_doc, zcl_cli_render_mempool_status, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(net_card(noschema_doc, zcl_cli_render_mempool_status, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(net_card(NET_HEALTHY, zcl_cli_render_network_status, false,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        memset(big, 'X', sizeof(big));
        ASSERT(net_card(MEMPOOL_LIVE, zcl_cli_render_mempool_status, true,
                        false, 80, big, 8) == 0);
        ASSERT(big[0] == '\0');
        for (size_t i = 8; i < sizeof(big); i++)
            ASSERT_EQ(big[i], 'X');

        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            ASSERT(json_read(&root, cases[i].doc, strlen(cases[i].doc)));
            ASSERT(zcl_cli_render_core_card(&root, &human, out,
                                            sizeof(out))
                   == cases[i].render(&root, &human, direct,
                                      sizeof(direct)));
            ASSERT_STR_EQ(out, direct);
            ASSERT(zcl_cli_render_doc(cases[i].doc, strlen(cases[i].doc),
                                      cases[i].path, &human, out,
                                      sizeof(out)) > 0);
            ASSERT_STR_EQ(out, direct);
            ASSERT(strstr(out, cases[i].needle) != NULL);
            ASSERT(strstr(out, "\"data_schema\"") == NULL);
            memset(out, 'Q', sizeof(out));
            ASSERT(zcl_cli_render_doc(cases[i].doc, strlen(cases[i].doc),
                                      cases[i].path, &machine, out,
                                      sizeof(out)) == 0);
            ASSERT(out[0] == 'Q');
            json_free(&root);
        }
        ASSERT(json_read(&root, tip_doc, strlen(tip_doc)));
        ASSERT(zcl_cli_render_core_card(&root, &human, out, sizeof(out))
               > 0);
        ASSERT(strstr(out, "Chain tip: block 1") != NULL);
        json_free(&root);
        PASS();
    } _test_next:;
    return failures;
}

/* -- the peer latency card --------------------------------------------- */

static int test_peer_latency(void)
{
    int failures = 0;
    static const char peers_want[] =
        "Peer latency: 2 peers (2 measured)\n"
        "  ADDR" "                        " "DIR  " "PING     " "MIN      "
        "AVG      " "CLIENT\n"
        "  203.0.113.7:8233" "            " "in   " "101.2ms  " "7.3ms    "
        "103.5ms  " "/ZClassic23:0.1.0/\n"
        "  192.0.2.44:8233" "             " "out  " "12.0ms   " "-        "
        "12.3ms   " "/MagicBean:2.0.9/\n"
        "next: z23 core network peers list\n";
    static const char peers_narrow[] =
        "Peer latency: 2 peers (2 measured)\n"
        "  ADDR" "  " "DIR  " "PING     " "MIN      " "AVG\n"
        "  203..." "in   " "101.2ms  " "7.3ms    " "103.5ms\n"
        "  192..." "out  " "12.0ms   " "-        " "12.3ms\n"
        "next: z23 core network peers list\n";
    static const char peers_null_want[] =
        "Peer latency: 1 peer (0 measured)\n"
        "  ADDR" "                        " "DIR  " "PING     " "MIN      "
        "AVG      " "CLIENT\n"
        "  198.51.100.3:8233" "           " "in   " "-        " "-        "
        "-        " "/ZClassic23:0.1.0/\n"
        "next: z23 core network peers list\n";
    static const char peers_empty_want[] =
        "Peer latency: 0 peers connected\n"
        "next: z23 core network status\n";
    static const char peers_odd_want[] =
        "Peer latency: 2 peers (0 measured)\n"
        "  ADDR" "                        " "DIR  " "PING     " "MIN      "
        "AVG      " "CLIENT\n"
        "  198.51.100.9:8233" "           " "in   " "-        " "-        "
        "-        " "-\n"
        "  198.51.100.10:8233" "          " "out  " "-        " "-        "
        "-        " "/MagicBean:2.0.9/\n"
        "next: z23 core network peers list\n";
    static const char peers_clip_want[] =
        "Peer latency: 1 peer (1 measured)\n"
        "  ADDR" "                        " "DIR  " "PING     " "MIN      "
        "AVG      " "CLIENT\n"
        "  203.0.113.7:8233" "            " "in   " "101.2ms  " "7.3ms    "
        "103.5ms  " "/ZClassic23:0.1...\n"
        "next: z23 core network peers list\n";
    static const char peers_inject_want[] =
        "Peer latency: 1 peer (1 measured)\n"
        "  ADDR" "                        " "DIR  " "PING     " "MIN      "
        "AVG      " "CLIENT\n"
        "  203.0.113.9:8233" "            " "out  " "3.5ms    " "-        "
        "-        " "/Mag?ic?:2/\n"
        "next: z23 core network peers list\n";
    static const char peers_dashes_want[] =
        "Peer latency: 2 peers (0 measured)\n"
        "  ADDR" "                        " "DIR  " "PING     " "MIN      "
        "AVG      " "CLIENT\n"
        "  -" "                           " "out  " "-        " "-        "
        "-        " "-\n"
        "  -" "                           " "out  " "-        " "-        "
        "-        " "-\n"
        "next: z23 core network peers list\n";
    static const char peers_item_doc[] = PEERS_DOC("\"items\":[7,\"x\"]");
    char out[4096];
    char doc[4096];
    struct json_value root;
    struct zcl_cli_render_env three = {
        .human = true, .ansi = false, .width = 80, .max_rows = 3,
    };
    struct zcl_cli_render_env budget = three;
    size_t n;

    TEST("the peer latency table renders its facts and hides telemetry") {
        n = net_card(PEERS_LIVE, zcl_cli_render_peer_latency, true, false,
                     80, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, peers_want);
        ASSERT(net_plain_ascii(out));
        ASSERT(net_lines_fit(out, 80));
        ASSERT(strstr(out, "peer_id") == NULL);
        ASSERT(strstr(out, "170100") == NULL);
        ASSERT(strstr(out, "_page") == NULL);
        ASSERT(strstr(out, "103.47") == NULL);

        n = net_card(PEERS_NULL, zcl_cli_render_peer_latency, true, false,
                     80, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, peers_null_want);

        n = net_card(PEERS_ODD, zcl_cli_render_peer_latency, true, false,
                     80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT_STR_EQ(out, peers_odd_want);

        n = net_card(PEERS_EMPTY, zcl_cli_render_peer_latency, true, false,
                     80, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, peers_empty_want);

        n = net_card(PEERS_CLIP, zcl_cli_render_peer_latency, true, false,
                     80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT_STR_EQ(out, peers_clip_want);
        ASSERT(net_lines_fit(out, 80));

        n = net_card(PEERS_INJECT, zcl_cli_render_peer_latency, true, false,
                     80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT_STR_EQ(out, peers_inject_want);
        ASSERT(strchr(out, '\033') == NULL);
        ASSERT(net_plain_ascii(out));

        n = net_card(peers_item_doc, zcl_cli_render_peer_latency, true,
                     false, 80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT_STR_EQ(out, peers_dashes_want);

        n = net_card(PEERS_LIVE, zcl_cli_render_peer_latency, true, false,
                     40, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, peers_narrow);
        ASSERT(net_plain_ascii(out));
        ASSERT(net_lines_fit(out, 40));

        n = net_card(PEERS_LIVE, zcl_cli_render_peer_latency, true, false,
                     60, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(net_lines_fit(out, 60));
        ASSERT(strstr(out, "  ADDR                DIR  PING     MIN      "
                           "AVG      CLIENT\n") != NULL);
        ASSERT(strstr(out, "  203.0.113.7:8233    in   101.2ms  7.3ms    "
                           "103.5ms  /ZC...\n") != NULL);

        n = net_card(PEERS_CLIP, zcl_cli_render_peer_latency, true, false,
                     240, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "/ZClassic23:0.1.0(src:2dfcad61108c)/\n")
               != NULL);
        ASSERT(net_lines_fit(out, 240));

        n = net_card(PEERS_LIVE, zcl_cli_render_peer_latency, true, true,
                     80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mPeer latency: 2 peers (2 measured)\033[0m")
               != NULL);
        ASSERT(strstr(out, "\033[1m  ADDR") != NULL);
        net_strip_ansi(out);
        ASSERT_STR_EQ(out, peers_want);

        peers_doc_n(doc, sizeof(doc), 15);
        n = net_card(doc, zcl_cli_render_peer_latency, true, false, 80,
                     out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "Peer latency: 15 peers (15 measured)\n") != NULL);
        ASSERT(strstr(out, "  ... (3 more, use --json)\n") != NULL);
        ASSERT_EQ(net_count(out, "10.0.0."), 12u);
        ASSERT(strstr(out, "10.0.0.12:8233") != NULL);
        ASSERT(strstr(out, "10.0.0.13:8233") == NULL);
        ASSERT(net_plain_ascii(out));
        ASSERT(net_lines_fit(out, 80));

        ASSERT(json_read(&root, doc, strlen(doc)));
        ASSERT(zcl_cli_render_peer_latency(&root, &three, out,
                                           sizeof(out)) > 0);
        ASSERT(strstr(out, "  ... (12 more, use --json)\n") != NULL);
        ASSERT_EQ(net_count(out, "10.0.0."), 3u);
        json_free(&root);

        budget.max_rows = 0;
        ASSERT(json_read(&root, doc, strlen(doc)));
        ASSERT(zcl_cli_render_peer_latency(&root, &budget, out,
                                           sizeof(out)) > 0);
        ASSERT_EQ(net_count(out, "10.0.0."), 12u);
        json_free(&root);
        PASS();
    } _test_next:;
    return failures;
}

static int test_peer_latency_gates(void)
{
    int failures = 0;
    static const char error_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":false,\"data_schema\":"
        "\"zcl.peer_latency.v1\",\"data\":{\"items\":[]}}";
    static const char wrong_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":"
        "\"zcl.peers.v1\",\"data\":{\"items\":[{\"addr\":\"x\"}]}}";
    static const char array_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":"
        "\"zcl.peer_latency.v1\",\"data\":[]}";
    static const char noitems_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":"
        "\"zcl.peer_latency.v1\",\"data\":{\"size\":1}}";
    static const char items_obj_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":"
        "\"zcl.peer_latency.v1\",\"data\":{\"items\":{\"a\":1}}}";
    static const char noschema_doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{\"items\":[]}}";
    char out[4096];
    char direct[4096];
    char big[64];
    struct json_value root;
    struct zcl_cli_render_env human = {
        .human = true, .ansi = false, .width = 80, .max_rows = 24,
    };
    struct zcl_cli_render_env machine = human;

    machine.human = false;
    TEST("peer latency refusals and the doc wiring") {
        memset(out, 'Q', sizeof(out));
        ASSERT(json_read(&root, PEERS_LIVE, strlen(PEERS_LIVE)));
        ASSERT(zcl_cli_render_peer_latency(&root, &machine, out,
                                           sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(zcl_cli_render_peer_latency(NULL, &human, out,
                                           sizeof(out)) == 0);
        ASSERT(zcl_cli_render_peer_latency(&root, NULL, out,
                                           sizeof(out)) == 0);
        ASSERT(zcl_cli_render_peer_latency(&root, &human, NULL,
                                           sizeof(out)) == 0);
        ASSERT(zcl_cli_render_peer_latency(&root, &human, out, 0) == 0);
        ASSERT(out[0] == 'Q');
        json_free(&root);
        ASSERT(net_card(error_doc, zcl_cli_render_peer_latency, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(net_card(wrong_doc, zcl_cli_render_peer_latency, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(net_card(array_doc, zcl_cli_render_peer_latency, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(net_card(noitems_doc, zcl_cli_render_peer_latency, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(net_card(items_obj_doc, zcl_cli_render_peer_latency, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(net_card(noschema_doc, zcl_cli_render_peer_latency, true,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(net_card(PEERS_LIVE, zcl_cli_render_peer_latency, false,
                        false, 80, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        memset(big, 'X', sizeof(big));
        ASSERT(net_card(PEERS_LIVE, zcl_cli_render_peer_latency, true,
                        false, 80, big, 8) == 0);
        ASSERT(big[0] == '\0');
        for (size_t i = 8; i < sizeof(big); i++)
            ASSERT_EQ(big[i], 'X');

        ASSERT(json_read(&root, PEERS_LIVE, strlen(PEERS_LIVE)));
        ASSERT(zcl_cli_render_net_card(&root, &human, out, sizeof(out))
               == zcl_cli_render_peer_latency(&root, &human, direct,
                                              sizeof(direct)));
        ASSERT_STR_EQ(out, direct);
        ASSERT(zcl_cli_render_core_card(&root, &human, out, sizeof(out))
               == zcl_cli_render_peer_latency(&root, &human, direct,
                                              sizeof(direct)));
        ASSERT_STR_EQ(out, direct);
        ASSERT(zcl_cli_render_doc(PEERS_LIVE, strlen(PEERS_LIVE),
                                  "core.network.peers.latency", &human,
                                  out, sizeof(out)) > 0);
        ASSERT_STR_EQ(out, direct);
        ASSERT(strstr(out, "\"data_schema\"") == NULL);
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(PEERS_LIVE, strlen(PEERS_LIVE),
                                  "core.network.peers.latency", &machine,
                                  out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        json_free(&root);
        ASSERT(zcl_cli_render_doc(PEERS_EMPTY, strlen(PEERS_EMPTY),
                                  "core.network.peers.latency", &human,
                                  out, sizeof(out)) > 0);
        ASSERT(strstr(out, "Peer latency: 0 peers connected\n") != NULL);
        ASSERT(strstr(out, "next: z23 core network status\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

int test_cli_render_net(void)
{
    int failures = 0;

    failures += test_net_cards();
    failures += test_net_gates();
    failures += test_peer_latency();
    failures += test_peer_latency_gates();
    printf("=== cli_render_net: %d failures ===\n", failures);
    return failures;
}
