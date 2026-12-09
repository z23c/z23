/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render_wallet - the `z23 core wallet balance` and `z23 core
 * wallet status` human terminal cards (tools/command/cli_render_wallet.c)
 * and their dispatch wiring in cli_render_status.c
 * (zcl_cli_render_core_card). Pipes stay canonical JSON.
 *
 * make t-fast ONLY=cli_render_wallet
 */

#include "test/test_core.h"

#include "command/cli_render.h"
#include "command/cli_render_priv.h"
#include "json/json.h"

#include <string.h>

/* Envelope around one wallet card data object. */
#define WAL_BAL(data) \
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"zcl.wallet_balance.v1\",\"data\":{" data "}}"
#define WAL_STATUS(data) \
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"zcl.wallet_status.v1\",\"data\":{" data "}}"

static const char *const BAL_DOC = WAL_BAL(
    "\"transparent\":\"0.00299700\",\"private\":\"0.00000000\",\"encumbered\":\"0.00000000\","
    "\"total\":\"0.00299700\",\"transparent_source\":\"memory\",\"transparent_sources_agree\":true,"
    "\"wallet_height\":123456,\"chain_height\":123456,\"memory_confirmed_transactions\":5,"
    "\"durable_confirmed_transactions\":5,\"_page\":{\"total_fields\":9}");

static const char *const BAL_CATCHUP = WAL_BAL(
    "\"transparent\":\"0.00299700\",\"private\":\"0.00000000\",\"encumbered\":\"0.10000000\","
    "\"total\":\"0.10299700\",\"transparent_sources_agree\":false,\"wallet_height\":100,"
    "\"chain_height\":123456,\"durable_confirmed_transactions\":3");

static const char *const BAL_MISSING = WAL_BAL(
    "\"transparent\":\"1.00000000\",\"private\":\"\",\"wallet_height\":7,\"chain_height\":7,"
    "\"durable_confirmed_transactions\":0");

static const char *const BAL_INJECT = WAL_BAL(
    "\"transparent\":\"0.0\\u00011\",\"private\":\"\\u001b[31m\",\"encumbered\":\"0.00000000\","
    "\"total\":\"0.0\\u00011\",\"transparent_sources_agree\":true,\"wallet_height\":1,"
    "\"chain_height\":1,\"durable_confirmed_transactions\":1");

static const char *const BAL_ERROR =
    "{\"schema\":\"zcl.result.v1\",\"ok\":false,\"data_schema\":\"zcl.wallet_balance.v1\",\"data\":{\"total\":\"1.0\"}}";

static const char *const BAL_STR =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"zcl.wallet_balance.v1\",\"data\":\"not an object\"}";

static const char *const OTHER =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"zcl.wallet_other.v1\",\"data\":{}}";

static const char *const ST_READY = WAL_STATUS(
    "\"balance\":\"1.23456789\",\"unconfirmed_balance\":\"0.00000000\",\"immature_balance\":\"0.00000000\","
    "\"balance_available\":true,\"wallet_readiness\":\"ready\",\"wallet_db_mode\":\"separate\","
    "\"txcount\":42,\"keypoolsize\":100,\"paytxfee\":\"0.00010000\","
    "\"persistence\":{\"healthy\":true,\"locked\":false,\"open\":true,\"canary_ok\":true,"
    "\"corrupt_rows\":0,\"mismatch\":false,\"sapling_unscannable\":0,\"sapling_damaged\":0,"
    "\"last_error\":\"\",\"canary_last_ok_ts\":1796763023},"
    "\"lock\":{\"encrypted_at_rest\":true,\"unlocked\":false,\"locked\":true},"
    "\"sapling\":{\"prover_ready\":true,\"witness_ready\":true,\"witness_state\":\"ready\","
    "\"witness_missing_notes\":0,\"witness_stale_notes\":0},"
    "\"scan\":{\"status\":\"complete\",\"scanned_through\":123456},\"_page\":{\"total_fields\":21}");

static const char *const ST_RICH = WAL_STATUS(
    "\"balance\":\"1.00000000\",\"unconfirmed_balance\":\"0.50000000\",\"immature_balance\":\"0.25000000\","
    "\"balance_available\":true,\"wallet_readiness\":\"ready\",\"txcount\":9,\"keypoolsize\":10,"
    "\"persistence\":{\"healthy\":true,\"corrupt_rows\":0,\"mismatch\":false,\"sapling_damaged\":0,"
    "\"last_error\":\"\"},\"lock\":{\"encrypted_at_rest\":true,\"unlocked\":true,\"locked\":false},"
    "\"sapling\":{\"prover_ready\":true,\"witness_ready\":true,\"witness_missing_notes\":0,"
    "\"witness_stale_notes\":0}");

static const char *const ST_ATTN = WAL_STATUS(
    "\"balance\":\"1.23456789\",\"unconfirmed_balance\":\"0.00000000\",\"immature_balance\":\"0.00000000\","
    "\"balance_available\":false,\"wallet_readiness\":\"ready\",\"txcount\":42,\"keypoolsize\":100,"
    "\"paytxfee\":\"0.00010000\",\"persistence\":{\"healthy\":false,\"corrupt_rows\":2,"
    "\"mismatch\":true,\"sapling_damaged\":3,\"last_error\":\"db busy\","
    "\"canary_last_ok_ts\":1796763023},\"lock\":{\"encrypted_at_rest\":true,\"locked\":true},"
    "\"sapling\":{\"prover_ready\":false,\"witness_ready\":false,\"witness_missing_notes\":5,"
    "\"witness_stale_notes\":7},\"scan\":{\"status\":\"incomplete\",\"scanned_through\":99}");

static const char *const ST_NOBAL = WAL_STATUS(
    "\"balance\":\"\",\"unconfirmed_balance\":\"0.00000000\",\"immature_balance\":\"0.00000000\","
    "\"balance_available\":true,\"wallet_readiness\":\"syncing\",\"lock\":{\"encrypted_at_rest\":false}");

/* Render doc through one wallet card; 0 when the card refuses. */
static size_t wallet_render(const char *doc, bool balance, bool human,
                            bool ansi, int width, char *out, size_t cap)
{
    struct json_value root;
    struct zcl_cli_render_env e = {.human = human, .ansi = ansi,
                                   .width = width, .max_rows = 24};
    size_t n;
    if (!json_read(&root, doc, strlen(doc)))
        return 0;
    n = balance ? zcl_cli_render_wallet_balance(&root, &e, out, cap)
                : zcl_cli_render_wallet_status(&root, &e, out, cap);
    json_free(&root);
    return n;
}

/* The everyday call: human, plain, 80 columns. */
static size_t wallet_card(const char *doc, bool balance, char *out, size_t cap)
{
    return wallet_render(doc, balance, true, false, 80, out, cap);
}

/* Strip ANSI CSI sequences in place. */
static void wallet_strip_ansi(char *s)
{
    char *w = s;
    for (const char *r = s; *r;) {
        if (*r == '\033' && r[1] == '[') {
            r += 2;
            while (*r && !(*r >= 0x40 && *r <= 0x7e))
                r++;
            if (*r)
                r++;
            continue;
        }
        *w++ = *r++;
    }
    *w = '\0';
}

/* Every byte is printable ASCII or a newline. */
static int wallet_plain_ascii(const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        if (*p != '\n' && (*p < 0x20u || *p > 0x7eu))
            return 0;
    return 1;
}

/* No raw line exceeds width columns. */
static int wallet_lines_fit(const char *s, int width)
{
    const char *p = s;
    while (*p) {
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

static int test_wallet_balance_cards(void)
{
    int failures = 0;
    static const char want[] =
        "Wallet balance: 0.00299700 ZCL\n"
        "  transparent 0.00299700 ZCL\n"
        "  private     0.00000000 ZCL\n"
        "  synced      block 123456 (5 confirmed tx)\n"
        "next: z23 core wallet status\n";
    static const char catchup[] =
        "Wallet balance: 0.10299700 ZCL\n"
        "  transparent 0.00299700 ZCL\n"
        "  private     0.00000000 ZCL\n"
        "  encumbered  0.10000000 ZCL\n"
        "  synced      block 100 of 123456 (catching up)\n"
        "  warning     memory and durable transparent balances differ\n"
        "next: z23 core wallet status\n";
    static const char missing[] =
        "Wallet balance: unavailable\n"
        "  transparent 1.00000000 ZCL\n"
        "  private     - ZCL\n"
        "  synced      block 7 (0 confirmed tx)\n"
        "next: z23 core wallet status\n";
    static const char injected[] =
        "Wallet balance: 0.0?1 ZCL\n"
        "  transparent 0.0?1 ZCL\n"
        "  private     ?[31m ZCL\n"
        "  synced      block 1 (1 confirmed tx)\n"
        "next: z23 core wallet status\n";
    char out[4096];

    TEST("wallet balance card: rows, honest omissions, no telemetry") {
        size_t n = wallet_card(BAL_DOC, true, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        ASSERT(wallet_plain_ascii(out));
        ASSERT(wallet_lines_fit(out, 80));
        ASSERT(strstr(out, "_page") == NULL);
        ASSERT(strstr(out, "total_fields") == NULL);
        ASSERT(strstr(out, "memory") == NULL);
        ASSERT(strchr(out, '\033') == NULL);
        n = wallet_render(BAL_DOC, true, true, false, 40, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(wallet_lines_fit(out, 40));

        n = wallet_render(BAL_DOC, true, true, true, 80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mWallet balance: 0.00299700 ZCL\033[0m\n") != NULL);
        wallet_strip_ansi(out);
        ASSERT_STR_EQ(out, want);

        n = wallet_card(BAL_CATCHUP, true, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, catchup);
        ASSERT(wallet_lines_fit(out, 80));

        n = wallet_card(BAL_MISSING, true, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, missing);
        ASSERT(strstr(out, "warning") == NULL);

        n = wallet_card(BAL_INJECT, true, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, injected);
        ASSERT(wallet_plain_ascii(out));
        ASSERT(strchr(out, '\033') == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_wallet_status_cards(void)
{
    int failures = 0;
    static const char ready[] =
        "Wallet: ready (encrypted, locked)\n"
        "  balance     1.23456789 ZCL\n"
        "  shielded    prover ready, witnesses ready\n"
        "  storage     healthy (42 tx, 100 keys in pool)\n"
        "  scan        complete (block 123456)\n"
        "  fee         0.00010000 ZCL/kB\n"
        "next: z23 core wallet balance\n";
    static const char rich[] =
        "Wallet: ready (encrypted, unlocked)\n"
        "  balance     1.00000000 ZCL (+0.50000000 unconfirmed) "
        "(+0.25000000 immature)\n"
        "  shielded    prover ready, witnesses ready\n"
        "  storage     healthy (9 tx, 10 keys in pool)\n"
        "next: z23 core wallet balance\n";
    static const char attn[] =
        "Wallet: attention needed\n"
        "  balance     unavailable\n"
        "  shielded    prover not ready, witnesses not ready, 5 notes "
        "missing witnesses,\n"
        "              7 notes with stale witnesses\n"
        "  storage     unhealthy (2 corrupt rows, row mismatch, 3 damaged "
        "shielded rows,\n"
        "              db busy)\n"
        "  scan        incomplete (block 99)\n"
        "  fee         0.00010000 ZCL/kB\n"
        "next: z23 core wallet balance\n";
    static const char nobal[] =
        "Wallet: attention needed\n"
        "  balance     unavailable\n"
        "  shielded    prover not ready, witnesses not ready\n"
        "  storage     unhealthy (needs attention)\n"
        "next: z23 core wallet balance\n";
    char out[4096];

    TEST("wallet status card: readiness, honesty, no overclaim") {
        size_t n = wallet_card(ST_READY, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, ready);
        ASSERT(wallet_plain_ascii(out));
        ASSERT(wallet_lines_fit(out, 80));
        ASSERT(strstr(out, "_page") == NULL);
        ASSERT(strstr(out, "total_fields") == NULL);
        ASSERT(strstr(out, "1796763023") == NULL);
        ASSERT(strstr(out, "canary") == NULL);
        ASSERT(strstr(out, "separate") == NULL);
        ASSERT(strstr(out, "witness_state") == NULL);
        n = wallet_render(ST_READY, false, true, false, 40, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(wallet_lines_fit(out, 40));

        n = wallet_render(ST_READY, false, true, true, 80, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mWallet: ready (encrypted, locked)\033[0m\n") != NULL);
        wallet_strip_ansi(out);
        ASSERT_STR_EQ(out, ready);

        n = wallet_card(ST_RICH, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, rich);
        ASSERT(wallet_lines_fit(out, 80));
        ASSERT(strstr(out, "scan") == NULL);
        ASSERT(strstr(out, "fee") == NULL);

        /* Persistence damage outranks the document's own "ready". */
        n = wallet_card(ST_ATTN, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, attn);
        ASSERT(wallet_plain_ascii(out));
        ASSERT(wallet_lines_fit(out, 80));
        ASSERT(strstr(out, "1796763023") == NULL);
        n = wallet_render(ST_ATTN, false, true, false, 40, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(wallet_plain_ascii(out));
        ASSERT(wallet_lines_fit(out, 40));

        /* A missing persistence report never reads as healthy. */
        n = wallet_card(ST_NOBAL, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, nobal);
        PASS();
    } _test_next:;
    return failures;
}

static int test_wallet_refusals(void)
{
    int failures = 0;
    char out[4096];
    char direct[4096];
    char big[64];
    struct json_value root;
    struct zcl_cli_render_env human = {.human = true, .ansi = false,
                                       .width = 80, .max_rows = 24};
    struct zcl_cli_render_env machine = human;
    static size_t (*const entry[2])(const struct json_value *,
                                    const struct zcl_cli_render_env *,
                                    char *, size_t) = {
        zcl_cli_render_wallet_balance, zcl_cli_render_wallet_status};
    machine.human = false;
    TEST("wallet cards: machines, bad shapes and short buffers get JSON") {
        size_t n;
        memset(out, 'Q', sizeof(out));
        ASSERT(wallet_render(BAL_DOC, true, false, false, 80, out, sizeof(out)) == 0);
        ASSERT(wallet_render(ST_READY, false, false, false, 80, out, sizeof(out)) == 0);
        ASSERT(wallet_card(BAL_ERROR, true, out, sizeof(out)) == 0);
        ASSERT(wallet_card(BAL_STR, true, out, sizeof(out)) == 0);
        ASSERT(wallet_card(OTHER, true, out, sizeof(out)) == 0);
        ASSERT(wallet_card(OTHER, false, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(out[sizeof(out) - 1] == 'Q');

        ASSERT(json_read(&root, BAL_DOC, strlen(BAL_DOC)));
        for (int i = 0; i < 2; i++) {
            ASSERT(entry[i](NULL, &human, out, sizeof(out)) == 0);
            ASSERT(entry[i](&root, NULL, out, sizeof(out)) == 0);
            ASSERT(entry[i](&root, &human, NULL, sizeof(out)) == 0);
            ASSERT(entry[i](&root, &human, out, 0) == 0);
        }
        ASSERT(out[0] == 'Q');
        json_free(&root);

        memset(big, 'X', sizeof(big));
        ASSERT(wallet_card(BAL_DOC, true, big, 8) == 0);
        ASSERT(big[0] == '\0');
        for (size_t i = 8; i < sizeof(big); i++)
            ASSERT_EQ(big[i], 'X');
        /* The core-card chain and the doc entry both reach the cards. */
        ASSERT(json_read(&root, BAL_DOC, strlen(BAL_DOC)));
        n = zcl_cli_render_core_card(&root, &human, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(wallet_card(BAL_DOC, true, direct, sizeof(direct)) == n);
        ASSERT_STR_EQ(out, direct);
        json_free(&root);

        ASSERT(json_read(&root, ST_READY, strlen(ST_READY)));
        n = zcl_cli_render_core_card(&root, &human, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(wallet_card(ST_READY, false, direct, sizeof(direct)) == n);
        ASSERT_STR_EQ(out, direct);
        json_free(&root);

        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(BAL_DOC, strlen(BAL_DOC),
                                  "core.wallet.balance", &human, out,
                                  sizeof(out)) > 0);
        ASSERT(wallet_card(BAL_DOC, true, direct, sizeof(direct))
               == strlen(out));
        ASSERT_STR_EQ(out, direct);

        ASSERT(zcl_cli_render_doc(ST_READY, strlen(ST_READY),
                                  "core.wallet.status", &human, direct,
                                  sizeof(direct)) > 0);
        n = wallet_card(ST_READY, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(direct));
        ASSERT_STR_EQ(direct, out);
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(BAL_DOC, strlen(BAL_DOC),
                                  "core.wallet.balance", &machine, out,
                                  sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        PASS();
    } _test_next:;
    return failures;
}

int test_cli_render_wallet(void)
{
    int failures = test_wallet_balance_cards();
    failures += test_wallet_status_cards();
    failures += test_wallet_refusals();
    printf("=== cli_render_wallet: %d failures ===\n", failures);
    return failures;
}
