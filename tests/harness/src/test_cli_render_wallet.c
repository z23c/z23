/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render_wallet - the `z23 core wallet balance`, `z23 core wallet
 * status`, `z23 core wallet summary` and `z23 core wallet audit` human
 * terminal cards (tools/command/cli_render_wallet.c), their dispatch
 * wiring in cli_render_status.c (zcl_cli_render_core_card via
 * zcl_cli_render_wallet_card) and the wallet-card dispatcher order.
 * Pipes stay canonical JSON.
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
#define WAL_SUM(data) \
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"zcl.wallet_summary.v1\",\"data\":{" data "}}"
#define WAL_AUDIT(data) \
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"zcl.wallet_audit.v1\",\"data\":{" data "}}"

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

static const char *const SUM_READY = WAL_SUM(
    "\"shielded_state\":\"ok\",\"spendable\":\"1.23456789\",\"spendable_total\":\"2.00000000\","
    "\"pending\":\"0.50000000\",\"pending_notes\":2,\"pending_min_confirmations_needed\":3,"
    "\"unready\":\"0.25000000\",\"unready_notes\":1,\"reconciling_notes\":2,"
    "\"sending\":\"0.00000000\",\"public\":\"3.00000000\",\"immature\":\"0.00000000\","
    "\"tip_height\":123456,\"header_height\":123456,\"scanned_through_height\":123456,"
    "\"blocks_behind\":0,\"peer_count\":8,\"current\":true,"
    "\"locked\":false,\"encrypted\":true,\"shielded_keys\":3,\"send_allowed\":true,"
    "\"send_blocked_reason\":\"\",\"balance_available\":true,\"wallet_readiness\":\"ready\","
    "\"spendable_zat\":123456789,\"spendable_total_zat\":200000000,\"pending_zat\":50000000,"
    "\"unready_zat\":25000000,\"sending_zat\":0,\"public_zat\":300000000,\"immature_zat\":0,"
    "\"_page\":{\"total_fields\":30}");

static const char *const SUM_BLOCKED = WAL_SUM(
    "\"shielded_state\":\"ok\",\"spendable\":\"0.00000000\",\"spendable_total\":\"0.00000000\","
    "\"pending\":\"0.00000000\",\"pending_notes\":0,\"pending_min_confirmations_needed\":0,"
    "\"unready\":\"0.00000000\",\"unready_notes\":0,\"reconciling_notes\":0,"
    "\"sending\":\"0.00000000\",\"public\":\"0.00000000\",\"immature\":\"0.00000000\","
    "\"tip_height\":123456,\"header_height\":123455,\"scanned_through_height\":99,"
    "\"blocks_behind\":123356,\"peer_count\":0,\"current\":false,"
    "\"locked\":true,\"encrypted\":true,\"shielded_keys\":1,\"send_allowed\":false,"
    "\"send_blocked_reason\":\"wallet locked: enter the passphrase to send\","
    "\"balance_available\":true,\"wallet_readiness\":\"locked\","
    "\"_page\":{\"total_fields\":24}");

static const char *const SUM_UNAVAIL = WAL_SUM(
    "\"shielded_state\":\"ok\",\"spendable\":\"1.00000000\",\"spendable_total\":\"1.00000000\","
    "\"pending\":\"0.00000000\",\"pending_notes\":0,\"pending_min_confirmations_needed\":0,"
    "\"unready\":\"0.00000000\",\"unready_notes\":0,\"reconciling_notes\":0,"
    "\"sending\":\"0.00000000\",\"public\":\"2.00000000\",\"immature\":\"0.00000000\","
    "\"tip_height\":100,\"header_height\":100,\"scanned_through_height\":100,"
    "\"blocks_behind\":2,\"peer_count\":3,\"current\":false,"
    "\"locked\":false,\"encrypted\":true,\"shielded_keys\":2,\"send_allowed\":true,"
    "\"send_blocked_reason\":\"\",\"balance_available\":false,"
    "\"wallet_readiness\":\"syncing\"");

static const char *const SUM_NOKEYS = WAL_SUM(
    "\"shielded_state\":\"keys_unavailable\",\"spendable\":null,\"spendable_total\":null,"
    "\"pending\":null,\"pending_notes\":null,\"pending_min_confirmations_needed\":null,"
    "\"unready\":null,\"unready_notes\":null,\"reconciling_notes\":null,"
    "\"sending\":null,\"public\":\"3.00000000\",\"immature\":\"0.00000000\","
    "\"tip_height\":50,\"header_height\":55,\"scanned_through_height\":null,"
    "\"blocks_behind\":5,\"peer_count\":1,\"current\":false,"
    "\"locked\":false,\"encrypted\":false,\"shielded_keys\":0,\"send_allowed\":true,"
    "\"send_blocked_reason\":\"\",\"balance_available\":true,\"wallet_readiness\":\"\"");

static const char *const SUM_INJECT = WAL_SUM(
    "\"shielded_state\":\"\\u0001ok\",\"spendable\":\"0.0\\u00011\","
    "\"spendable_total\":\"0.0\\u00011\",\"pending\":\"0.00000000\","
    "\"unready\":\"0.00000000\",\"reconciling_notes\":0,"
    "\"sending\":\"0.00000000\",\"public\":\"0.0\\u00011\",\"immature\":\"0.00000000\","
    "\"tip_height\":1,\"header_height\":1,\"scanned_through_height\":1,"
    "\"blocks_behind\":0,\"peer_count\":0,\"current\":false,"
    "\"locked\":true,\"encrypted\":true,\"shielded_keys\":0,\"send_allowed\":false,"
    "\"send_blocked_reason\":\"\\u001b[31m locked\",\"balance_available\":true,"
    "\"wallet_readiness\":\"rea\\u007fdy\"");

static const char *const SUM_ERROR =
    "{\"schema\":\"zcl.result.v1\",\"ok\":false,\"data_schema\":\"zcl.wallet_summary.v1\",\"data\":{\"spendable\":\"1.0\"}}";

static const char *const SUM_STR =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"zcl.wallet_summary.v1\",\"data\":\"not an object\"}";

static const char *const AUD_CLEAN = WAL_AUDIT(
    "\"chain_height\":123456,"
    "\"summary\":{\"verified_balance\":\"2.00000000\",\"verified_utxos\":3,"
    "\"phantom_balance\":\"0.00000000\",\"phantom_utxos\":0,"
    "\"wallet_claims\":\"2.00000000\",\"shielded_balance\":\"1.00000000\","
    "\"shielded_notes\":2,\"true_total_balance\":\"3.00000000\","
    "\"discrepancy\":\"0.00000000\",\"getbalance_reports\":\"3.00000000\","
    "\"sqlite_verified_balance\":\"2.00000000\"},"
    "\"addresses\":["
    "{\"address\":\"t1aBvUttuWafh7XLaLDF8nFwHRg9p1hm5U\",\"verified_balance\":\"1.00000000\",\"verified_utxos\":2},"
    "{\"address\":\"t1XaQcAtcZUkKk4njLhG7Qf7of1xs1t9dZ\",\"verified_balance\":\"1.00000000\",\"verified_utxos\":1}],"
    "\"verified_utxos\":[{\"txid\":\"aabbccdd\",\"vout\":0}],"
    "\"_page\":{\"total_fields\":5}");

static const char *const AUD_PHANTOM = WAL_AUDIT(
    "\"chain_height\":123456,"
    "\"summary\":{\"verified_balance\":\"2.00000000\",\"verified_utxos\":3,"
    "\"phantom_balance\":\"0.50000000\",\"phantom_utxos\":1,"
    "\"wallet_claims\":\"2.50000000\",\"shielded_balance\":\"1.00000000\","
    "\"shielded_notes\":2,\"true_total_balance\":\"3.00000000\","
    "\"discrepancy\":\"0.50000000\"},"
    "\"addresses\":["
    "{\"address\":\"t1aBvUttuWafh7XLaLDF8nFwHRg9p1hm5U\",\"verified_balance\":\"1.00000000\",\"verified_utxos\":2},"
    "{\"address\":\"t1XaQcAtcZUkKk4njLhG7Qf7of1xs1t9dZ\",\"verified_balance\":\"0.50000000\",\"verified_utxos\":1},"
    "{\"address\":\"t1FakeAddr3ssWithNoFunds0000000000\",\"verified_balance\":\"0.00000000\",\"verified_utxos\":0},"
    "{\"address\":\"t1AnotherFakeAddressHere00000000000\",\"verified_balance\":\"0.00000000\",\"verified_utxos\":0},"
    "{\"address\":\"t1FifthAddressNeverShownToTheUser00000\",\"verified_balance\":\"0.00000000\",\"verified_utxos\":0}],"
    "\"_page\":{\"total_fields\":5}");

static const char *const AUD_NOSUM = WAL_AUDIT(
    "\"chain_height\":123456,\"addresses\":[]");

static const char *const AUD_SUM_ARR = WAL_AUDIT(
    "\"chain_height\":99,\"summary\":[],\"addresses\":[]");

static const char *const AUD_INJECT = WAL_AUDIT(
    "\"chain_height\":1,"
    "\"summary\":{\"verified_balance\":\"\\u001b[31m\",\"verified_utxos\":0,"
    "\"phantom_balance\":\"0.0\\u00011\",\"phantom_utxos\":2,"
    "\"wallet_claims\":\"0.0\\u00011\",\"shielded_balance\":\"1.00000000\","
    "\"shielded_notes\":2,\"true_total_balance\":\"\\u001b[31m\","
    "\"discrepancy\":\"0.0\\u00011\"},"
    "\"addresses\":[{\"address\":\"\\u001b[31maddr\",\"verified_balance\":\"0.00000000\",\"verified_utxos\":0}],"
    "\"_page\":{\"total_fields\":2}");

static const char *const AUD_ERROR =
    "{\"schema\":\"zcl.result.v1\",\"ok\":false,\"data_schema\":\"zcl.wallet_audit.v1\",\"data\":{\"chain_height\":1}}";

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

/* Render doc through one of the new wallet cards (summary true, audit
 * false); 0 when the card refuses. */
static size_t wallet_new_render(const char *doc, bool summary, bool human,
                                bool ansi, int width, char *out, size_t cap)
{
    struct json_value root;
    struct zcl_cli_render_env e = {.human = human, .ansi = ansi,
                                   .width = width, .max_rows = 24};
    size_t n;
    if (!json_read(&root, doc, strlen(doc)))
        return 0;
    n = summary ? zcl_cli_render_wallet_summary(&root, &e, out, cap)
                : zcl_cli_render_wallet_audit(&root, &e, out, cap);
    json_free(&root);
    return n;
}

/* The everyday call for a new card: human, plain, 80 columns. */
static size_t wallet_new_card(const char *doc, bool summary, char *out,
                              size_t cap)
{
    return wallet_new_render(doc, summary, true, false, 80, out, cap);
}

/* Render doc through the wallet-card dispatcher. */
static size_t wallet_dispatch_card(const char *doc, char *out, size_t cap)
{
    struct json_value root;
    struct zcl_cli_render_env e = {.human = true, .ansi = false,
                                   .width = 80, .max_rows = 24};
    size_t n;
    if (!json_read(&root, doc, strlen(doc)))
        return 0;
    n = zcl_cli_render_wallet_card(&root, &e, out, cap);
    json_free(&root);
    return n;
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

static int test_wallet_summary_cards(void)
{
    int failures = 0;
    static const char ready[] =
        "Wallet summary: ready (encrypted, unlocked)\n"
        "  private     1.23456789 ZCL spendable, 0.50000000 pending, "
        "0.25000000 unready\n"
        "  public      3.00000000 ZCL\n"
        "  shielded    ok (2 reconciling) (3 key(s))\n"
        "  sync        block 123456 (current)\n"
        "next: z23 core wallet balance\n";
    static const char blocked[] =
        "Wallet summary: locked (send blocked)\n"
        "  private     0.00000000 ZCL spendable\n"
        "  public      0.00000000 ZCL\n"
        "  shielded    ok (1 key(s))\n"
        "  sync        block 99 (123356 blocks behind)\n"
        "  blocked     wallet locked: enter the passphrase to send\n"
        "next: z23 core wallet balance\n";
    static const char unavail[] =
        "Wallet summary: balance unavailable\n"
        "  private     1.00000000 ZCL spendable\n"
        "  public      2.00000000 ZCL\n"
        "  shielded    ok (2 key(s))\n"
        "  sync        block 100 (2 blocks behind)\n"
        "next: z23 core wallet balance\n";
    static const char nokeys[] =
        "Wallet summary: unknown (unencrypted)\n"
        "  private     - ZCL spendable\n"
        "  public      3.00000000 ZCL\n"
        "  shielded    keys_unavailable\n"
        "  sync        block 0 (5 blocks behind)\n"
        "next: z23 core wallet balance\n";
    static const char injected[] =
        "Wallet summary: rea?dy (send blocked)\n"
        "  private     0.0?1 ZCL spendable\n"
        "  public      0.0?1 ZCL\n"
        "  shielded    ?ok\n"
        "  sync        block 1 (0 blocks behind)\n"
        "  blocked     ?[31m locked\n"
        "next: z23 core wallet balance\n";
    char out[4096];

    TEST("wallet summary card: rows, honest omissions, no telemetry") {
        size_t n = wallet_new_card(SUM_READY, true, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, ready);
        ASSERT(wallet_plain_ascii(out));
        ASSERT(wallet_lines_fit(out, 80));
        ASSERT(strstr(out, "_page") == NULL);
        ASSERT(strstr(out, "total_fields") == NULL);
        ASSERT(strstr(out, "_zat") == NULL);
        ASSERT(strstr(out, "123456789") == NULL);
        ASSERT(strstr(out, "200000000") == NULL);
        ASSERT(strstr(out, "min_confirmations") == NULL);
        ASSERT(strstr(out, "pending_notes") == NULL);
        ASSERT(strchr(out, '\033') == NULL);
        n = wallet_new_render(SUM_READY, true, true, false, 40, out,
                              sizeof(out));
        ASSERT(n > 0);
        ASSERT(wallet_lines_fit(out, 40));
        ASSERT(wallet_plain_ascii(out));

        n = wallet_new_render(SUM_READY, true, true, true, 80, out,
                              sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mWallet summary: ready "
                           "(encrypted, unlocked)\033[0m\n") != NULL);
        wallet_strip_ansi(out);
        ASSERT_STR_EQ(out, ready);

        n = wallet_new_card(SUM_BLOCKED, true, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, blocked);
        ASSERT(wallet_lines_fit(out, 80));
        n = wallet_new_render(SUM_BLOCKED, true, true, false, 40, out,
                              sizeof(out));
        ASSERT(n > 0);
        ASSERT(wallet_lines_fit(out, 40));
        ASSERT(wallet_plain_ascii(out));

        /* An untrustworthy balance outranks every other headline. */
        n = wallet_new_card(SUM_UNAVAIL, true, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, unavail);
        ASSERT(strstr(out, "send blocked") == NULL);
        ASSERT(strstr(out, "blocked") == NULL);

        /* Null holdings read as "-", never as a zero balance. */
        n = wallet_new_card(SUM_NOKEYS, true, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, nokeys);

        n = wallet_new_card(SUM_INJECT, true, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, injected);
        ASSERT(wallet_plain_ascii(out));
        ASSERT(strchr(out, '\033') == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_wallet_audit_cards(void)
{
    int failures = 0;
    static const char clean[] =
        "Wallet audit: clean (block 123456)\n"
        "  total       3.00000000 ZCL (2.00000000 public, 1.00000000 shielded)\n"
        "  utxos       3 verified, 2 shielded note(s)\n"
        "  address     t1aBvUttuWafh7XLaLDF8nFwHRg9p1hm5U  1.00000000 ZCL "
        "(2 UTXO(s))\n"
        "  address     t1XaQcAtcZUkKk4njLhG7Qf7of1xs1t9dZ  1.00000000 ZCL "
        "(1 UTXO(s))\n"
        "next: z23 core wallet status\n";
    static const char phantom[] =
        "Wallet audit: discrepancy detected (block 123456)\n"
        "  total       3.00000000 ZCL (2.00000000 public, 1.00000000 shielded)\n"
        "  utxos       3 verified, 2 shielded note(s)\n"
        "  warning     1 phantom UTXO(s) (0.50000000 ZCL), discrepancy "
        "0.50000000 ZCL\n"
        "  address     t1aBvUttuWafh7XLaLDF8nFwHRg9p1hm5U  1.00000000 ZCL "
        "(2 UTXO(s))\n"
        "  address     t1XaQcAtcZUkKk4njLhG7Qf7of1xs1t9dZ  0.50000000 ZCL "
        "(1 UTXO(s))\n"
        "  address     t1FakeAddr3ssWithNoFunds0000000000  0.00000000 ZCL "
        "(0 UTXO(s))\n"
        "  address     t1AnotherFakeAddressHere00000000000  0.00000000 ZCL "
        "(0 UTXO(s))\n"
        "  ...         (1 more addresses, use --json)\n"
        "next: z23 core wallet status\n";
    static const char nosum[] =
        "Wallet audit: discrepancy detected (block 123456)\n"
        "  total       - ZCL (- public, - shielded)\n"
        "  utxos       0 verified, 0 shielded note(s)\n"
        "next: z23 core wallet status\n";
    static const char sum_arr[] =
        "Wallet audit: discrepancy detected (block 99)\n"
        "  total       - ZCL (- public, - shielded)\n"
        "  utxos       0 verified, 0 shielded note(s)\n"
        "next: z23 core wallet status\n";
    static const char injected[] =
        "Wallet audit: discrepancy detected (block 1)\n"
        "  total       ?[31m ZCL (?[31m public, 1.00000000 shielded)\n"
        "  utxos       0 verified, 2 shielded note(s)\n"
        "  warning     2 phantom UTXO(s) (0.0?1 ZCL), discrepancy 0.0?1 ZCL\n"
        "  address     ?[31maddr  0.00000000 ZCL (0 UTXO(s))\n"
        "next: z23 core wallet status\n";
    char out[4096];

    TEST("wallet audit card: fail-closed verdict, bounded rows") {
        size_t n = wallet_new_card(AUD_CLEAN, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, clean);
        ASSERT(wallet_plain_ascii(out));
        ASSERT(wallet_lines_fit(out, 80));
        ASSERT(strstr(out, "warning") == NULL);
        ASSERT(strstr(out, "phantom") == NULL);
        ASSERT(strstr(out, "_page") == NULL);
        ASSERT(strstr(out, "total_fields") == NULL);
        ASSERT(strstr(out, "txid") == NULL);
        ASSERT(strstr(out, "aabbccdd") == NULL);
        ASSERT(strstr(out, "getbalance") == NULL);
        ASSERT(strstr(out, "sqlite") == NULL);
        ASSERT(strstr(out, "wallet_claims") == NULL);
        ASSERT(strchr(out, '\033') == NULL);
        n = wallet_new_render(AUD_CLEAN, false, true, false, 40, out,
                              sizeof(out));
        ASSERT(n > 0);
        ASSERT(wallet_lines_fit(out, 40));
        ASSERT(wallet_plain_ascii(out));

        n = wallet_new_render(AUD_CLEAN, false, true, true, 80, out,
                              sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mWallet audit: clean (block 123456)"
                           "\033[0m\n") != NULL);
        wallet_strip_ansi(out);
        ASSERT_STR_EQ(out, clean);

        n = wallet_new_card(AUD_PHANTOM, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, phantom);
        ASSERT(wallet_lines_fit(out, 80));
        ASSERT(strstr(out, "t1FifthAddress") == NULL);
        n = wallet_new_render(AUD_PHANTOM, false, true, false, 40, out,
                              sizeof(out));
        ASSERT(n > 0);
        ASSERT(wallet_lines_fit(out, 40));
        ASSERT(wallet_plain_ascii(out));

        /* A missing or non-object summary is never clean. */
        n = wallet_new_card(AUD_NOSUM, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, nosum);
        ASSERT(strstr(out, "clean (block") == NULL);
        n = wallet_new_card(AUD_SUM_ARR, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, sum_arr);
        ASSERT(strstr(out, "clean (block") == NULL);

        n = wallet_new_card(AUD_INJECT, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, injected);
        ASSERT(wallet_plain_ascii(out));
        ASSERT(strchr(out, '\033') == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_wallet_new_refusals(void)
{
    int failures = 0;
    char out[4096];
    char big[64];
    struct json_value root;
    struct zcl_cli_render_env human = {.human = true, .ansi = false,
                                       .width = 80, .max_rows = 24};
    static size_t (*const entry[3])(const struct json_value *,
                                    const struct zcl_cli_render_env *,
                                    char *, size_t) = {
        zcl_cli_render_wallet_summary, zcl_cli_render_wallet_audit,
        zcl_cli_render_wallet_card};
    TEST("summary and audit cards: machines, bad shapes, short buffers") {
        memset(out, 'Q', sizeof(out));
        ASSERT(wallet_new_render(SUM_READY, true, false, false, 80, out,
                                 sizeof(out)) == 0);
        ASSERT(wallet_new_render(AUD_CLEAN, false, false, false, 80, out,
                                 sizeof(out)) == 0);
        ASSERT(wallet_new_card(SUM_ERROR, true, out, sizeof(out)) == 0);
        ASSERT(wallet_new_card(AUD_ERROR, false, out, sizeof(out)) == 0);
        ASSERT(wallet_new_card(SUM_STR, true, out, sizeof(out)) == 0);
        ASSERT(wallet_new_card(OTHER, true, out, sizeof(out)) == 0);
        ASSERT(wallet_new_card(OTHER, false, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(out[sizeof(out) - 1] == 'Q');

        ASSERT(json_read(&root, SUM_READY, strlen(SUM_READY)));
        for (int i = 0; i < 3; i++) {
            ASSERT(entry[i](NULL, &human, out, sizeof(out)) == 0);
            ASSERT(entry[i](&root, NULL, out, sizeof(out)) == 0);
            ASSERT(entry[i](&root, &human, NULL, sizeof(out)) == 0);
            ASSERT(entry[i](&root, &human, out, 0) == 0);
        }
        ASSERT(out[0] == 'Q');
        json_free(&root);

        memset(big, 'X', sizeof(big));
        ASSERT(wallet_new_card(AUD_CLEAN, false, big, 8) == 0);
        ASSERT(big[0] == '\0');
        for (size_t i = 8; i < sizeof(big); i++)
            ASSERT_EQ(big[i], 'X');
        PASS();
    } _test_next:;
    return failures;
}

static int test_wallet_card_dispatch(void)
{
    int failures = 0;
    char out[4096];
    char direct[4096];
    struct json_value root;
    struct zcl_cli_render_env human = {.human = true, .ansi = false,
                                       .width = 80, .max_rows = 24};
    struct zcl_cli_render_env machine = human;
    machine.human = false;
    TEST("wallet dispatcher: balance, status, summary, audit order") {
        size_t n;
        /* Balance still wins first, status second. */
        ASSERT(wallet_dispatch_card(BAL_DOC, out, sizeof(out)) > 0);
        n = wallet_card(BAL_DOC, true, direct, sizeof(direct));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, direct);
        ASSERT(wallet_dispatch_card(ST_READY, out, sizeof(out)) > 0);
        n = wallet_card(ST_READY, false, direct, sizeof(direct));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, direct);

        ASSERT(wallet_dispatch_card(SUM_READY, out, sizeof(out)) > 0);
        n = wallet_new_card(SUM_READY, true, direct, sizeof(direct));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, direct);
        ASSERT(wallet_dispatch_card(AUD_CLEAN, out, sizeof(out)) > 0);
        n = wallet_new_card(AUD_CLEAN, false, direct, sizeof(direct));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, direct);
        ASSERT(wallet_dispatch_card(OTHER, out, sizeof(out)) == 0);

        /* The core-card chain reaches the wallet dispatcher. */
        ASSERT(json_read(&root, SUM_READY, strlen(SUM_READY)));
        n = zcl_cli_render_core_card(&root, &human, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(n == wallet_new_card(SUM_READY, true, direct, sizeof(direct)));
        ASSERT_STR_EQ(out, direct);
        ASSERT(zcl_cli_render_core_card(&root, &machine, out, sizeof(out)) == 0);
        json_free(&root);
        ASSERT(json_read(&root, AUD_PHANTOM, strlen(AUD_PHANTOM)));
        n = zcl_cli_render_core_card(&root, &human, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(n == wallet_new_card(AUD_PHANTOM, false, direct,
                                    sizeof(direct)));
        ASSERT_STR_EQ(out, direct);
        json_free(&root);

        /* The doc path routes the everyday commands to the new cards. */
        ASSERT(zcl_cli_render_doc(SUM_BLOCKED, strlen(SUM_BLOCKED),
                                  "core.wallet.summary", &human, out,
                                  sizeof(out)) > 0);
        n = wallet_new_card(SUM_BLOCKED, true, direct, sizeof(direct));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, direct);
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(AUD_CLEAN, strlen(AUD_CLEAN),
                                  "core.wallet.audit", &human, out,
                                  sizeof(out)) > 0);
        n = wallet_new_card(AUD_CLEAN, false, direct, sizeof(direct));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, direct);
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(SUM_READY, strlen(SUM_READY),
                                  "core.wallet.summary", &machine, out,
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
    failures += test_wallet_summary_cards();
    failures += test_wallet_audit_cards();
    failures += test_wallet_refusals();
    failures += test_wallet_new_refusals();
    failures += test_wallet_card_dispatch();
    printf("=== cli_render_wallet: %d failures ===\n", failures);
    return failures;
}
