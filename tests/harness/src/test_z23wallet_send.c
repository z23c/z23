/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: z23wallet_send group, the Send page (beta13 sendtab.cpp parity).
 * Address checksums and types, the amount validator, the four privacy
 * categories, every doSendTxValidations message in order with the
 * integer-zatoshi funds guard, memo encoding and its 512-byte limit, the
 * z_sendmany parameters byte for byte, the send-flow verdicts, the runner
 * against the fixture mock node (success, insufficient funds, operation
 * failed, still executing, connection lost mid-send, warming, a node without
 * the send key, malformed replies and uncertain outcomes), read-only recovery,
 * endpoint binding and the page state across restart. Every case uses fixture nodes.
 * Only synthetic addresses (repeated-byte payloads) are used, so nothing here can
 * reach a real wallet. Set ZW_SEND_SHOTS to a folder to also write a PNG of
 * every page state. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../../apps/z23wallet/src/zw_send.h"
#include "platform/time_compat.h"
#include "z23wallet_mock_node.h"

static int g_fail;
#define CHECK(name, cond) \
    do { \
        bool ok_ = (cond); \
        printf("  %s... %s\n", (name), ok_ ? "OK" : "FAIL"); \
        if (!ok_) g_fail++; \
    } while (0)

#define TMP "build/test-tmp/z23wallet_send"
#define FIX "tests/fixtures/z23wallet/rpc/"
#define COOKIE "__cookie__:fixturecookie0123456789"
#define NOW_S INT64_C(1700000016)
/* Synthetic, checksum-valid addresses: payloads are one repeated byte. */
#define T1 "t1KRqwQhktLV4BjbNLiuH6pb3AMoszZKcQB"
#define T2 "t1Lz5sUzNoMBWmq8qk1zS4q5A54RgF5e4Ua"
#define Z0 "zs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpq6d8g"
#define Z1 "zs1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zx3shhc"
#define ZC "zcCh611B2bV6yLqJsRz88ZhaJrixJogPqNyEp3xV8TcTwSKsHgmHQRAJnZbKHiWmZV9XPKHApqT6nDvah7HFpyv9hLHr7yH"
#define ZR "zregtestsapling1xvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxe0df5j"
#define TX "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e"
#define OPID "opid-11111111-2222-3333-4444-555555555555"

static void mkdirs(const char *path)
{
    char p[512];
    snprintf(p, sizeof(p), "%s", path);
    for (char *c = p + 1;; c++) {
        bool end = !*c;
        if (*c == '/' || end) {
            *c = 0;
#if defined(_WIN32)
            mkdir(p);
#else
            mkdir(p, 0700);
#endif
            if (end) break;
            *c = '/';
        }
    }
}

static void write_file(const char *dir, const char *name, const char *text)
{
    char p[600];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    FILE *f = fopen(p, "wb");
    if (f) { fputs(text, f); fclose(f); }
}

static void plan1(struct zw_send_plan *p, const char *from, const char *to, const char *amount, const char *memo)
{
    memset(p, 0, sizeof(*p));
    snprintf(p->from, sizeof(p->from), "%s", from);
    p->n = 1;
    p->fee = ZW_DEFAULT_FEE;
    snprintf(p->to[0].addr, sizeof(p->to[0].addr), "%s", to);
    snprintf(p->to[0].amount, sizeof(p->to[0].amount), "%s", amount);
    snprintf(p->to[0].memo, sizeof(p->to[0].memo), "%s", memo ? memo : "");
}

/* ---- pure plan ---- */

static void sv_addresses(void)
{
    char bad[128];
    CHECK("Sapling zs, Sprout zc, transparent t1 and regtest Sapling are valid with their types",
          zw_addr_check(Z0) == ZW_AT_SAPLING && zw_addr_check(Z1) == ZW_AT_SAPLING &&
          zw_addr_check(ZC) == ZW_AT_SPROUT && zw_addr_check(T1) == ZW_AT_TRANSPARENT &&
          zw_addr_check(ZR) == ZW_AT_SAPLING);
    snprintf(bad, sizeof(bad), "%s", T1);
    bad[10] = bad[10] == 'a' ? 'b' : 'a';
    CHECK("one changed character in a t-address fails its base58check", zw_addr_check(bad) == ZW_AT_INVALID);
    snprintf(bad, sizeof(bad), "%s", Z1);
    bad[20] = bad[20] == 'q' ? 'p' : 'q';
    CHECK("one changed character in a Sapling address fails its bech32 checksum", zw_addr_check(bad) == ZW_AT_INVALID);
    snprintf(bad, sizeof(bad), "%s", Z1);
    bad[5] = (char)(bad[5] - 32);
    CHECK("mixed-case bech32 is refused", zw_addr_check(bad) == ZW_AT_INVALID);
}

static void sv_address_rules(void)
{
    CHECK("wrong lengths, empty and non-alphanumeric text are invalid",
          zw_addr_check("t1KRqwQhktLV4BjbNLiuH6pb3AMoszZKcQ") == ZW_AT_INVALID && zw_addr_check("") == ZW_AT_INVALID &&
          zw_addr_check("t1KRqwQhktLV4BjbNLiuH6pb3AMoszZKc-B") == ZW_AT_INVALID);
    CHECK("isZAddress / isTAddress", zw_addr_is_z(Z0) && zw_addr_is_z(ZC) && !zw_addr_is_z(T1) && zw_addr_is_t(T1));
    uint8_t h[32];
    zw_sha256((const uint8_t *)"abc", 3, h);
    CHECK("SHA-256 of \"abc\" (FIPS 180-4 vector)", h[0] == 0xba && h[1] == 0x78 && h[31] == 0xad);
    CHECK("look-alike: same first and last 5, different middle; never the same address",
          zw_addr_lookalike("t1KRqXXXXXXXXXXXXXXXXXXXXXXXXXZKcQB", T1) && !zw_addr_lookalike(T1, T1) &&
          !zw_addr_lookalike(T2, T1));
}

static void sv_amounts(void)
{
    int64_t z = -1;
    CHECK("amount text: empty, zero, \".\", valid, 8 decimals",
          zw_amount_text("", &z) == ZW_AMT_EMPTY && zw_amount_text("0", &z) == ZW_AMT_ZERO &&
          zw_amount_text(".", &z) == ZW_AMT_ZERO && zw_amount_text("1.5", &z) == ZW_AMT_OK && z == 150000000 &&
          zw_amount_text("0.00000001", &z) == ZW_AMT_OK && z == 1 && zw_amount_text(" 2 ", &z) == ZW_AMT_OK);
    CHECK("amount text: 9 decimals, 9 integer digits, letters and above MAX_MONEY are refused",
          zw_amount_text("0.000000001", &z) == ZW_AMT_BAD && zw_amount_text("123456789", &z) == ZW_AMT_BAD &&
          zw_amount_text("1e3", &z) == ZW_AMT_BAD && zw_amount_text("21000001", &z) == ZW_AMT_BAD);
    char d[40];
    zw_decimal(11990000, d, sizeof(d));
    bool a = !strcmp(d, "0.1199");
    zw_decimal(150000000, d, sizeof(d));
    bool b = !strcmp(d, "1.5");
    zw_decimal(0, d, sizeof(d));
    CHECK("getDecimalString: 0.1199, 1.5, 0", a && b && !strcmp(d, "0"));
    const char *t;
    size_t n = zw_trimmed("\xC2\xA0 x y\t\xE3\x80\x80", &t);
    CHECK("QString::trimmed also trims U+00A0 and U+3000", n == 3 && !strncmp(t, "x y", 3));
}

static void sv_categories(void)
{
    struct zw_send_plan p;
    plan1(&p, Z0, Z1, "1", NULL);
    bool zz = zw_send_category(&p) == ZW_CAT_PRIVATE;
    plan1(&p, T1, Z0, "1", NULL);
    bool tz = zw_send_category(&p) == ZW_CAT_SHIELDING;
    plan1(&p, Z0, T1, "1", NULL);
    bool zt = zw_send_category(&p) == ZW_CAT_DESHIELD;
    plan1(&p, T1, T2, "1", NULL);
    bool tt = zw_send_category(&p) == ZW_CAT_PUBLIC;
    CHECK("four categories: z->z private, t->z shielding, z->t de-shield, t->t public", zz && tz && zt && tt);
    plan1(&p, Z0, "zs1notarealaddress", "1", NULL);
    CHECK("an unrecognised recipient counts as public (fail safe: de-shield from z)",
          zw_send_category(&p) == ZW_CAT_DESHIELD);
    CHECK("four confirm titles", !strcmp(zw_send_confirm_title(ZW_CAT_PRIVATE), "Confirm private transaction") &&
          !strcmp(zw_send_confirm_title(ZW_CAT_SHIELDING), "Confirm shielding transaction") &&
          !strcmp(zw_send_confirm_title(ZW_CAT_PUBLIC), "Confirm public transaction") &&
          !strcmp(zw_send_confirm_title(ZW_CAT_DESHIELD), "Confirm DE-SHIELD (public) transaction"));
    enum gui_style st;
    plan1(&p, Z0, "", "", NULL);
    bool rest = !strcmp(zw_send_badge(&p, &st), "Enter who you are paying to see whether this send is private");
    plan1(&p, Z0, T1, "", NULL);
    const char *b = zw_send_badge(&p, &st);
    CHECK("badge: resting text, then the de-shield verdict in red", rest && st == GS_BADGE_DANGER &&
          strstr(b, "De-shield \xE2\x80\x94 this leaves your private balance and becomes public forever"));
}

static bool validates_to(const struct zw_send_plan *p, const struct zw_funds *f, bool syncing, const char *want)
{
    char err[400];
    bool ok = zw_send_validate(p, f, syncing, false, "main", err, sizeof(err));
    if (want) return !ok && !strcmp(err, want);
    return ok;
}

static void sv_validation(void)
{
    struct zw_send_plan p;
    char network_err[200];
    const char *test_t = "tmDddJvU8KbjorUxUQyQAW6wpduLWnF6ZnG";
    plan1(&p, Z0, ZR, "0.1", NULL);
    CHECK("mainnet review rejects a checksummed regtest Sapling recipient",
          !zw_send_validate(&p, NULL, false, false, "main", network_err, sizeof(network_err)) &&
          strstr(network_err, "recipient address"));
    plan1(&p, test_t, ZR, "0.1", NULL);
    CHECK("regtest accepts its shielded destination and public test version",
          zw_send_validate(&p, NULL, false, false, "regtest", network_err, sizeof(network_err)));
    CHECK("testnet rejects regtest Sapling even with shared transparent version",
          !zw_send_validate(&p, NULL, false, true, "test", network_err, sizeof(network_err)));
    plan1(&p, ZR, T1, "0.1", NULL);
    CHECK("regtest rejects mainnet transparent recipient",
          !zw_send_validate(&p, NULL, false, false, "regtest", network_err, sizeof(network_err)));
    plan1(&p, Z0, test_t, "0.1", NULL);
    CHECK("regtest refuses a mainnet source",
          !zw_send_validate(&p, NULL, false, false, "regtest", network_err, sizeof(network_err)) &&
          strstr(network_err, "source address"));
    plan1(&p, Z0, ZC, "0.1", NULL);
    CHECK("mainnet still admits a valid Sprout recipient",
          zw_send_validate(&p, NULL, false, false, "main", network_err, sizeof(network_err)));
    struct zw_funds f = { true, 1625000000, 1600000000 };
    plan1(&p, "", T1, "1", NULL);
    CHECK("1. From Address is Invalid", validates_to(&p, &f, false, "From Address is Invalid"));
    plan1(&p, Z0, "", "1", NULL);
    CHECK("2a. Recipient Address is Invalid (empty)", validates_to(&p, &f, false, "Recipient Address is Invalid"));
    plan1(&p, Z0, "t1nope", "1", NULL);
    CHECK("2b. Recipient Address %1 is Invalid", validates_to(&p, &f, false, "Recipient Address t1nope is Invalid"));
    plan1(&p, Z0, T1, "99.123456789", NULL);
    CHECK("3. Amount '%1' is invalid!", validates_to(&p, &f, false, "Amount '99.123456789' is invalid!"));
    plan1(&p, Z0, T1, "", NULL);
    CHECK("4. Enter an amount greater than 0", validates_to(&p, &f, false,
          "Enter an amount greater than 0 for each recipient."));
    plan1(&p, Z0, T1, "16.1", NULL);
    CHECK("5a. still confirming", validates_to(&p, &f, false, "0.1001 ZCL of these funds is still confirming (about a "
          "few minutes). You can shield or send it as soon as it confirms."));
    plan1(&p, Z0, T1, "20", NULL);
    CHECK("5b. Not enough funds", validates_to(&p, &f, false, "Not enough funds. You're trying to send 20.0001 ZCL "
          "(including the fee), but this address only holds 16.25 ZCL."));
    CHECK("5c. no funds check while syncing", validates_to(&p, &f, true, NULL));
    struct zw_funds tight = { true, 12000000, 12000000 };
    plan1(&p, Z0, T1, "0.1199", NULL);
    CHECK("integer-zatoshi guard: 0.1199 + 0.0001 against 0.12 passes", validates_to(&p, &tight, false, NULL));
    plan1(&p, Z0, T1, "0.11990001", NULL);
    CHECK("one zatoshi more does not", !validates_to(&p, &tight, false, NULL));
    struct zw_funds unknown = { false, 0, 0 };
    plan1(&p, Z0, T1, "5", NULL);
    CHECK("an address with no balance row is left to the node", validates_to(&p, &unknown, false, NULL));
}

static void sv_params(void)
{
    struct zw_send_plan p;
    char out[4096], memo[2 * ZW_MEMO_MAX + 2];
    plan1(&p, Z0, " " T1 " ", "1.50", "ignored for t");
    bool keyed = zw_send_params(&p, "zq-KEY", out, sizeof(out)) &&
                 !strcmp(out, "[\"" Z0 "\",[{\"address\":\"" T1 "\",\"amount\":\"1.5\"}],1,0.0001,\"zq-KEY\"]");
    bool plain = zw_send_params(&p, NULL, out, sizeof(out)) &&
                 !strcmp(out, "[\"" Z0 "\",[{\"address\":\"" T1 "\",\"amount\":\"1.5\"}]]");
    CHECK("z_sendmany params byte-exact, keyed and unkeyed; no memo to a t-address", keyed && plain);
    p.explicit_fee = true;
    CHECK("opt-in default fee is explicit in beta15 legacy params", zw_send_params(&p, NULL, out, sizeof(out)) &&
          !strcmp(out, "[\"" Z0 "\",[{\"address\":\"" T1 "\",\"amount\":\"1.5\"}],1,0.0001]"));
    p.fee = 25000;
    CHECK("the reviewed custom fee survives fallback to an unkeyed node", zw_send_params(&p, NULL, out, sizeof(out)) &&
          !strcmp(out, "[\"" Z0 "\",[{\"address\":\"" T1 "\",\"amount\":\"1.5\"}],1,0.00025]"));
    CHECK("the keyed request carries the same custom fee", zw_send_params(&p, "zq-KEY", out, sizeof(out)) &&
          !strcmp(out, "[\"" Z0 "\",[{\"address\":\"" T1 "\",\"amount\":\"1.5\"}],1,0.00025,\"zq-KEY\"]"));
    plan1(&p, Z0, Z1, "0.001", "  hi \xC3\xA9\n");
    CHECK("memo: the trimmed UTF-8 as lowercase hex", zw_send_params(&p, NULL, out, sizeof(out)) &&
          !strcmp(out, "[\"" Z0 "\",[{\"address\":\"" Z1 "\",\"amount\":\"0.001\",\"memo\":\"686920c3a9\"}]]"));
    p.fee = 100;
    CHECK("Z23 params use memo_hex and node paytxfee", zw_send_params_for(&p, "zq-KEY", true, out, sizeof(out)) &&
          !strcmp(out, "[\"" Z0 "\",[{\"address\":\"" Z1 "\",\"amount\":\"0.001\",\"memo_hex\":\"686920c3a9\"}],1,0.000001,\"zq-KEY\"]"));
    struct zw_model fm = {0};
    bool fee_fallback = zw_send_default_fee(&fm) == ZW_DEFAULT_FEE;
    fm.info.has_paytxfee = true;
    fm.info.paytxfee = 100;
    CHECK("default fee follows node paytxfee when reported", fee_fallback && zw_send_default_fee(&fm) == 100);
    char big[ZW_MEMO_MAX + 2];
    memset(big, 'm', ZW_MEMO_MAX);
    big[ZW_MEMO_MAX] = 0;
    plan1(&p, Z0, Z1, "1", big);
    bool at_limit = zw_memo_hex(&p.to[0], memo, sizeof(memo)) && strlen(memo) == 2 * ZW_MEMO_MAX;
    CHECK("a 512-byte memo is encoded whole", at_limit);
    plan1(&p, "t1\"quote", T1, "1", NULL);
    CHECK("a from-address that needs escaping is refused, not escaped", !zw_send_params(&p, NULL, out, sizeof(out)));
    char totals[160];
    plan1(&p, Z0, T1, "1.5", NULL);
    zw_send_totals(&p, false, totals, sizeof(totals));
    CHECK("totals line", !strcmp(totals, "You'll send 1.5 ZCL + 0.0001 ZCL fee = 1.5001 ZCL"));
}

static void sv_flow(void)
{
    struct zw_rpc_error e = { .code = -28, .kind = ZW_ERR_RPC, .message = "Loading wallet..." };
    char msg[256];
    CHECK("warming answer to a keyed call is ambiguous (ask again with the key)",
          zw_flow_classify(ZW_ERR_RPC, &e, true, true, msg, sizeof(msg)) == ZW_CALL_AMBIGUOUS);
    struct zw_rpc_error old = { .code = -1, .kind = ZW_ERR_RPC, .message = "z_sendmany fromaddress amounts ( minconf ) ( fee )" };
    CHECK("usage text without idempotency_key: the node does not take the key",
          zw_flow_classify(ZW_ERR_RPC, &old, true, true, msg, sizeof(msg)) == ZW_CALL_KEY_UNSUPPORTED);
    CHECK("no connection on the first call is definitive; later it is ambiguous",
          zw_flow_classify(ZW_ERR_REFUSED, &e, true, true, msg, sizeof(msg)) == ZW_CALL_DEFINITIVE &&
          zw_flow_classify(ZW_ERR_REFUSED, &e, true, false, msg, sizeof(msg)) == ZW_CALL_AMBIGUOUS &&
          zw_flow_classify(ZW_ERR_TIMEOUT, &e, true, true, msg, sizeof(msg)) == ZW_CALL_AMBIGUOUS);
    struct zw_queue_entry q = { .present = true };
    struct zw_journal_entry j = { .present = true };
    struct zw_verdict v;
    snprintf(q.status, sizeof(q.status), "failed");
    snprintf(j.state, sizeof(j.state), "outcome_unknown");
    zw_flow_resolve(true, &q, true, &j, &v);
    CHECK("a keyed send whose queue says failed but journal says outcome_unknown is never 'failed'",
          v.state == ZW_FLOW_UNKNOWN && !strcmp(v.text, ZW_TXT_UNKNOWN));
    struct zw_queue_entry gone = { .present = false };
    zw_flow_resolve(false, &gone, false, &j, &v);
    CHECK("an unkeyed send the node forgot is 'lost', with a next step", v.state == ZW_FLOW_LOST &&
          strstr(v.text, "Check your transactions before sending again"));
    CHECK("humane errors: insufficient, locked, coinbase", strstr(zw_flow_humane("Insufficient funds"), "enough "
          "confirmed funds") && strstr(zw_flow_humane("Error: Please enter the wallet passphrase with "
          "walletpassphrase first."), "locked") && strstr(zw_flow_humane("Coinbase funds can only be sent to a zaddr"),
          "Mined (coinbase)"));
    CHECK("the usage text after an unanswered keyed call is not 'the node does not take the key'",
          zw_flow_classify(ZW_ERR_RPC, &old, true, false, msg, sizeof(msg)) == ZW_CALL_DEFINITIVE);
    char k1[ZW_SEND_KEY_MAX], k2[ZW_SEND_KEY_MAX];
    bool keys = zw_flow_new_key(k1) && zw_flow_new_key(k2);
    CHECK("keys: zq- plus 32 base62, never repeated", keys && strlen(k1) == 35 && !strncmp(k1, "zq-", 3) &&
          strcmp(k1, k2));
    CHECK("retry pace 1, 2, 4, 8, then 15 s", zw_flow_retry_delay_ms(1, 1000) == 1000 &&
          zw_flow_retry_delay_ms(4, 1000) == 8000 && zw_flow_retry_delay_ms(9, 1000) == 15000);
}

static void z23_state(const char *body, struct zw_verdict *v)
{
    struct json_value j;
    json_init(&j);
    if (!json_read(&j, body, strlen(body))) memset(&j, 0, sizeof(j));
    zw_flow_z23_state(&j, v);
    json_free(&j);
}

static bool unknown_state(const struct zw_verdict *v)
{
    return v->state == ZW_FLOW_UNKNOWN || v->state == ZW_FLOW_LOST;
}

/* Only a reply that proves nothing was sent is FAILED; the rest is unknown. */
static void sv_flow_unknown(void)
{
    struct zw_verdict v;
    z23_state("{\"state\":\"queued\",\"txid\":\"\",\"replayed\":false}", &v);
    bool queued = unknown_state(&v);
    z23_state("{\"state\":\"committed\",\"replayed\":false}", &v);
    bool no_txid = unknown_state(&v);
    z23_state("{\"state\":\"committed\",\"txid\":\"x y\"}", &v);
    bool bad_txid = unknown_state(&v) && !v.txid[0];
    z23_state("{\"state\":\"key_conflict\"}", &v);
    bool conflict = unknown_state(&v);
    CHECK("Z23: an unknown state, committed without a txid or with a bad one, key_conflict: all unknown",
          queued && no_txid && bad_txid && conflict);
    z23_state("{\"state\":\"outcome_unknown\",\"txid\":\"" TX "\"}", &v);
    CHECK("Z23 outcome_unknown says the payment may have been sent, not that the node was unreachable",
          v.state == ZW_FLOW_UNKNOWN && !strcmp(v.txid, TX) && !strcmp(v.text, zw_flow_z23_unknown_text()) &&
          !strstr(v.text, "could not reach"));
    z23_state("{\"state\":\"released\",\"message\":\"no funds\"}", &v);
    bool rel = v.state == ZW_FLOW_FAILED;
    z23_state("{\"state\":\"fee_changed\"}", &v);
    CHECK("Z23 released and fee_changed are 'not sent'", rel && v.state == ZW_FLOW_FAILED);
    struct zw_queue_entry q = { .present = true };
    struct zw_journal_entry none = { .present = false };
    snprintf(q.status, sizeof(q.status), "success");
    zw_flow_resolve(true, &q, false, &none, &v);
    CHECK("queue success without a txid is not 'sent'", unknown_state(&v) && !v.txid[0]);
    snprintf(q.status, sizeof(q.status), "failed");
    snprintf(q.error, sizeof(q.error), "16: tx-rejected-by-relay");
    zw_flow_resolve(false, &q, false, &none, &v);
    bool unclear = unknown_state(&v);
    snprintf(q.error, sizeof(q.error), "Insufficient transparent funds, have 1, need 2");
    zw_flow_resolve(false, &q, false, &none, &v);
    CHECK("a failed operation is 'not sent' only with an error that comes before broadcast",
          unclear && v.state == ZW_FLOW_FAILED);
    struct zw_journal_entry odd = { .present = true };
    snprintf(odd.state, sizeof(odd.state), "archived");
    zw_flow_resolve(true, &q, true, &odd, &v);
    CHECK("a journal state the wallet does not know is unknown", unknown_state(&v));
    CHECK("the 'not understood' text is the wallet's own wording, never 'you can try again'",
          zw_flow_is_flow_text(zw_flow_not_understood_text()) &&
          !strstr(zw_flow_humane(zw_flow_not_understood_text()), "try again"));
    CHECK("txids: 64 hex only", zw_txid_ok(TX) && !zw_txid_ok("x y") && !zw_txid_ok("") && !zw_txid_ok(TX "0"));
}

static void sv_flow_humane(void)
{
    struct zw_verdict v;
    z23_state("{\"state\":\"fee_changed\"}", &v);
    CHECK("humane error preserves fee_changed, proving, and view-only explanations",
          zw_flow_is_flow_text(v.text) && !strcmp(zw_flow_humane(v.text), v.text) &&
          strstr(zw_flow_humane("Shielded proving unavailable (backend=native, status=params_not_initialized)"), "Sapling params") &&
          strstr(zw_flow_humane("view-only balance synced from zclassicd"), "view-only"));
}

/* "Check again" on a stored record: only positive proof is "not sent". */
static void sv_flow_check(void)
{
    struct zw_verdict v;
    struct zw_queue_entry gone = { .present = false }, q = { .present = true };
    struct zw_journal_entry none = { .present = false }, j = { .present = true };
    zw_flow_resolve_check(&gone, true, &none, &v);
    bool absent = unknown_state(&v);
    zw_flow_resolve(true, &gone, true, &none, &v);
    bool runner = v.state == ZW_FLOW_FAILED; /* inside the runner, against the node that took it */
    CHECK("check: no queue entry and no journal row is unknown (a restarted or other node), never 'not sent'",
          absent && runner);
    snprintf(q.status, sizeof(q.status), "failed");
    snprintf(q.error, sizeof(q.error), "16: tx-rejected-by-relay");
    zw_flow_resolve_check(&q, true, &none, &v);
    bool unclear = unknown_state(&v);
    snprintf(q.error, sizeof(q.error), "Insufficient shielded funds, have 1, need 2");
    zw_flow_resolve_check(&q, true, &none, &v);
    CHECK("check: the queue's own failure counts only with an error from before broadcast",
          unclear && v.state == ZW_FLOW_FAILED);
    snprintf(j.state, sizeof(j.state), "released");
    zw_flow_resolve_check(&gone, true, &j, &v);
    bool released = v.state == ZW_FLOW_FAILED;
    snprintf(j.state, sizeof(j.state), "expired");
    zw_flow_resolve_check(&gone, true, &j, &v);
    CHECK("check: a journal row that says released or expired proves it was not sent",
          released && v.state == ZW_FLOW_EXPIRED);
}

/* ---- the runner against the mock node ---- */

struct node {
    struct zw_mock *mock;
    uint16_t port;
    char dir[128];
    struct zw_options opt;
    struct zw_model m;
};

static bool node_up(struct node *n, const char *scenario, const char *tag, bool legacy)
{
    memset(n, 0, sizeof(*n));
    snprintf(n->dir, sizeof(n->dir), TMP "/dd_%s", tag);
    mkdirs(n->dir);
    zw_mock_write_cookie(n->dir, COOKIE);
    char sc[256];
    snprintf(sc, sizeof(sc), FIX "%s", scenario);
    n->mock = zw_mock_start(sc, n->dir, &n->port);
    if (!n->mock) return false;
    snprintf(n->opt.datadir, sizeof(n->opt.datadir), "%s", n->dir);
    n->opt.rpcport = n->port;
    n->opt.profile = legacy ? ZW_PROFILE_ZCLASSICD : ZW_PROFILE_Z23;
    if (legacy) {
        write_file(n->dir, "zclassic.conf", "rpcuser=u\nrpcpassword=p\n");
        zw_mock_set_auth(n->mock, "u:p");
    }
    zw_model_init(&n->m, n->opt.profile);
    struct zw_rpc *r = calloc(1, sizeof(*r));
    if (!r) return false;
    r->opt = &n->opt;
    for (enum zw_query q = 0; q < ZW_Q_COUNT; q++) {
        struct zw_result res;
        memset(&res, 0, sizeof(res));
        zw_query_run(r, q, &res);
        zw_model_apply(&n->m, &res);
    }
    zw_endpoint_wipe(&r->ep);
    free(r);
    n->m.port = n->port;
    n->m.last_update_s = NOW_S;
    n->m.now_s = NOW_S;
    return true;
}

static void node_down(struct node *n)
{
    zw_mock_stop(n->mock);
    zw_model_free(&n->m);
}

static struct gui_window *headless(void)
{
    struct gui_window_desc d = { .title_utf8 = "t", .width = 1100, .height = 720, .surface = GUI_SURFACE_CPU,
                                 .backend = GUI_BACKEND_HEADLESS };
    struct gui_window *w = NULL;
    char err[64];
    gui_window_open(&d, &w, err, sizeof(err));
    return w;
}

static bool run_to_end(struct zw_sender *s, struct zw_send_status *st, uint32_t limit_ms)
{
    for (uint32_t t = 0; t < limit_ms && s; t += 10) {
        zw_sender_poll(s, st);
        if (zw_sender_finished(s)) { zw_sender_poll(s, st); return true; }
        platform_sleep_ms(10); /* real-clock: the runner waits on the mock node */
    }
    return false;
}

#define TESTKEY "zq-TESTKEY0000000000000000000000000"
#define KEYED_T1 "\"params\":[\"" Z0 "\",[{\"address\":\"" T1 "\",\"amount\":\"1.5\"}],1,0.0001,\"" TESTKEY "\"]"
#define PLAIN_T1 "\"params\":[\"" Z0 "\",[{\"address\":\"" T1 "\",\"amount\":\"1.5\"}]]"

/* What one runner case left behind: its end, and what the mock node saw. */
struct sent_calls {
    unsigned sends;          /* z_sendmany requests the node received */
    bool keyed_seen, plain_seen;
};

static bool runner_case(const char *scenario, bool legacy, struct zw_send_status *st, struct sent_calls *c)
{
    struct node n;
    struct gui_window *w = headless();
    memset(c, 0, sizeof(*c));
    bool ok = w && node_up(&n, scenario, scenario, legacy);
    if (!ok) { if (w) gui_window_close(w); return false; }
    struct zw_send_plan p;
    plan1(&p, Z0, T1, "1.5", NULL);
    char keyed[2048], plain[2048];
    ok = zw_send_params(&p, TESTKEY, keyed, sizeof(keyed)) && zw_send_params(&p, NULL, plain, sizeof(plain));
    struct zw_sender *s = ok ? zw_sender_start(w, &n.opt, &n.m, keyed, plain) : NULL;
    ok = run_to_end(s, st, 8000);
    zw_sender_free(s);
    c->sends = zw_mock_calls(n.mock, "z_sendmany");
    c->keyed_seen = zw_mock_saw(n.mock, KEYED_T1);
    c->plain_seen = zw_mock_saw(n.mock, PLAIN_T1);
    node_down(&n);
    gui_window_close(w);
    return ok;
}

/* One runner case and what must hold after it. keyed / plain: 1 seen, 0 not
 * seen, -1 either. txid: NULL any, else exactly. text: NULL any, else contained
 * in the status text or raw error. */
struct runner_expect {
    const char *scenario;
    bool legacy;
    enum zw_send_phase phase;
    unsigned sends;
    int keyed, plain;
    const char *txid, *text, *label;
};

static bool seen_as(int want, bool seen) { return want < 0 || (want == 1) == seen; }

static bool status_as(const struct runner_expect *x, const struct zw_send_status *st)
{
    if (st->phase != x->phase) return false;
    if (x->txid && strcmp(st->txid, x->txid)) return false;
    return !x->text || strstr(st->text, x->text) || strstr(st->raw, x->text);
}

static void runner_expect_run(const struct runner_expect *x)
{
    struct zw_send_status st;
    struct sent_calls c;
    bool done = runner_case(x->scenario, x->legacy, &st, &c);
    CHECK(x->label, done && status_as(x, &st) && c.sends == x->sends && seen_as(x->keyed, c.keyed_seen) &&
          seen_as(x->plain, c.plain_seen));
}

static const struct runner_expect k_runner_cases[] = {
    { "home_legacy", true, ZW_SP_FAILED, 1, 1, 0, NULL, "z_sendmany",
      "a rejected submission reports the unavailable z_sendmany method" },
    { "send_success", true, ZW_SP_SENT, 1, 1, 0, TX, NULL,
      "legacy: one keyed z_sendmany, byte-exact, then status polled to the txid" },
    { "send_conn_lost", true, ZW_SP_SENT, 2, 1, 0, TX, NULL,
      "connection lost mid-send: exactly 2 calls, both with the same key, sent once" },
    { "send_warming", true, ZW_SP_SENT, 2, 1, 0, NULL, NULL,
      "warming (-28) on a keyed call: asked again with the key (2 calls), then sent" },
    { "send_key_unsupported", true, ZW_SP_SENT, 2, 1, 1, NULL, NULL,
      "a node without the send key: 1 keyed call refused, then 1 plain call" },
    { "send_z23", false, ZW_SP_SENT, 1, -1, -1, TX, NULL, "Z23 node: one keyed send answers committed with the txid" },
    { "send_insufficient", true, ZW_SP_FAILED, 1, 1, 0, NULL, "Insufficient shielded funds",
      "insufficient funds: not sent, the node's text, exactly 1 call" },
    { "send_op_failed", true, ZW_SP_FAILED, 1, 1, 0, NULL, "Insufficient shielded funds",
      "operation failed before broadcast: not sent, after the journal is read, exactly 1 call" },
    { "send_malformed", true, ZW_SP_UNKNOWN, 2, 1, 0, NULL, "was not understood",
      "malformed replies: a broken body is asked again with the key, a non-string answer is an unknown outcome" },
    { "send_bad_answer", true, ZW_SP_UNKNOWN, 1, 1, 0, NULL, "may have been sent",
      "(a) a keyed answer that is neither a txid nor an operation id: unknown, 1 call" },
    { "send_z23_unknown_state", false, ZW_SP_UNKNOWN, 1, -1, -1, NULL, "may have been sent",
      "(b) a Z23 send state the wallet does not know: unknown, 1 call" },
    { "send_z23_no_txid", false, ZW_SP_UNKNOWN, 1, -1, -1, "", "may have been sent",
      "(c) committed without a txid: unknown, 1 call" },
    { "send_success_bad_txid", true, ZW_SP_UNKNOWN, 1, 1, 0, "", "no valid transaction id",
      "queue success with a txid that is not 64 hex: unknown, nothing shown as a txid, 1 call" },
    { "send_key_late", true, ZW_SP_UNKNOWN, 2, 1, 0, NULL, "refused a repeat",
      "usage text after an unanswered keyed call: unknown, 2 keyed calls and never the plain form" },
    { "send_op_unclear", true, ZW_SP_UNKNOWN, 2, 1, 1, NULL, "may have been sent",
      "an operation that failed with an error that may follow broadcast: unknown, not 'failed'" },
};

static void sv_runner_cases(void)
{
    for (size_t i = 0; i < sizeof(k_runner_cases) / sizeof(k_runner_cases[0]); i++)
        runner_expect_run(&k_runner_cases[i]);
    struct zw_send_status st;
    struct sent_calls c;
    bool done = runner_case("send_z23_outcome_unknown", false, &st, &c);
    CHECK("Z23 outcome_unknown: unknown with its txid and its own text (not 'could not reach'), 1 call", done &&
          st.phase == ZW_SP_UNKNOWN && !strcmp(st.txid, TX) && !strcmp(st.text, zw_flow_z23_unknown_text()) &&
          c.sends == 1);
    done = runner_case("send_insufficient", true, &st, &c);
    CHECK("insufficient funds: the humane text", done && strstr(st.raw, "Insufficient shielded funds") && strstr(zw_flow_humane(st.text), "enough confirmed funds"));
    done = runner_case("send_success", true, &st, &c);
    CHECK("the operation id is reported", done && !strcmp(st.opid, OPID));
    done = runner_case("send_op_failed", true, &st, &c);
    CHECK("the journal failure retains its operation ID", done && !strcmp(st.opid, OPID));
}

/* Third review nit: a Z23 node that answers in_progress to every repeat
 * answered every call; the outcome is unknown, but the node was reachable. */
static void sv_runner_in_progress(const struct zw_sender_timing *fast)
{
    struct zw_sender_timing quick = *fast;
    quick.retry_base_ms = 1; /* 40 repeats without the real back-off */
    zw_sender_set_timing(&quick);
    struct zw_send_status st;
    struct sent_calls c;
    bool done = runner_case("send_z23_in_progress", false, &st, &c);
    zw_sender_set_timing(fast);
    CHECK("Z23 in_progress on every repeat: unknown after 40 keyed calls, saying the node was still working "
          "(not 'could not reach the node')", done && st.phase == ZW_SP_UNKNOWN && c.sends == ZW_SEND_MAX_ATTEMPTS &&
          strstr(st.text, "still working") && !strstr(st.text, "could not reach"));
}

static void sv_runner_executing(void)
{
    struct zw_send_status st;
    struct node n;
    struct gui_window *w = headless();
    if (w && node_up(&n, "send_executing", "send_executing", true)) {
        struct zw_send_plan p;
        char keyed[2048];
        plan1(&p, Z0, T1, "1.5", NULL);
        zw_send_params(&p, "zq-K", keyed, sizeof(keyed));
        unsigned before = zw_mock_request_count(n.mock);
        struct zw_sender *s = zw_sender_start(w, &n.opt, &n.m, keyed, keyed);
        /* Outcome, not time: wait until the send and three status polls reached the mock. */
        for (int i = 0; s && i < 1000 && zw_mock_request_count(n.mock) < before + 4; i++)
            platform_sleep_ms(10); /* real-clock: the runner polls the mock node over loopback */
        zw_sender_poll(s, &st);
        bool polled = s && zw_mock_request_count(n.mock) >= before + 4 && st.phase == ZW_SP_PROGRESS &&
                      !zw_sender_finished(s) && zw_mock_calls(n.mock, "z_sendmany") == 1;
        zw_sender_free(s);
        CHECK("still executing: progress text, not finished, polling, 1 call", polled &&
              !strcmp(st.text, ZW_TXT_SENDING));
        node_down(&n);
    }
    if (w) gui_window_close(w);
}

/* Integration decision 2026-11-24: the Send calls left the zclassicd read
 * allowlist for their own gated check (this table replaces the assertion
 * "the allowlist gained exactly the Send calls"). */
static const struct { const char *method; bool read, gated; } k_methods[] = {
    { "getinfo", true, false },          { "gettransaction", true, false },
    { "z_sendmany", false, true },       { "z_getoperationstatus", false, true },
    { "z_listsendjournal", false, true }, { "getrawmempool", false, true },
    { "sendtoaddress", false, false },   { "z_getnewaddress", false, false },
    { "z_getoperationresult", false, false },
};

/* Who may send what: z_sendmany only the confirmed send's runner (may_send),
 * the status reads that runner and its check (send_flow). */
static const struct { const char *method; bool may_send, send_flow, allowed; } k_clients[] = {
    { "z_sendmany", true, true, true },            { "z_sendmany", false, true, false },
    { "z_getoperationstatus", false, true, true }, { "z_getoperationstatus", false, false, false },
    { "getrawmempool", false, true, true },        { "sendtoaddress", true, true, false },
};

static bool method_tables_hold(void)
{
    for (size_t i = 0; i < sizeof(k_methods) / sizeof(k_methods[0]); i++)
        if (zw_rpc_legacy_allowed(k_methods[i].method) != k_methods[i].read ||
            zw_rpc_send_flow_method(k_methods[i].method) != k_methods[i].gated)
            return false;
    for (size_t i = 0; i < sizeof(k_clients) / sizeof(k_clients[0]); i++)
        if (zw_rpc_send_flow_allowed(k_clients[i].method, k_clients[i].may_send, k_clients[i].send_flow) !=
            k_clients[i].allowed)
            return false;
    return true;
}

/* Every Send call from a plain read client is refused before a byte leaves. */
static bool read_client_refuses(struct zw_rpc *r)
{
    static const char *const calls[] = { "z_sendmany", "z_getoperationstatus", "z_listsendjournal",
                                         "getrawmempool", "sendtoaddress" };
    struct json_value v;
    struct zw_rpc_error e;
    bool refused = true;
    json_init(&v);
    for (size_t i = 0; i < sizeof(calls) / sizeof(calls[0]); i++)
        refused = refused && zw_rpc_call(r, calls[i], "[]", &v, &e) == ZW_ERR_RPC;
    json_free(&v);
    return refused;
}

/* The "Check again" client reads the operation status and still cannot send. */
static bool check_client_reads_only(struct zw_rpc *r, struct zw_mock *mock)
{
    struct json_value v;
    struct zw_rpc_error e;
    json_init(&v);
    r->send_flow = true;
    unsigned before = zw_mock_calls(mock, "z_sendmany");
    bool status = zw_rpc_call(r, "z_getoperationstatus", "[[\"" OPID "\"]]", &v, &e) == ZW_OK;
    bool refused = zw_rpc_call(r, "z_sendmany", "[]", &v, &e) == ZW_ERR_RPC;
    json_free(&v);
    return status && refused && zw_mock_calls(mock, "z_sendmany") == before &&
           zw_mock_calls(mock, "z_getoperationstatus") == 1;
}

static void sv_allowlist(void)
{
    struct node n;
    if (!node_up(&n, "send_success", "allow", true)) { CHECK("mock up", false); return; }
    struct zw_rpc *r = calloc(1, sizeof(*r));
    if (!r) { node_down(&n); return; }
    r->opt = &n.opt;
    unsigned before = zw_mock_request_count(n.mock);
    CHECK("a plain read client sends none of the Send calls (z_sendmany, its status, journal and mempool reads) "
          "nor sendtoaddress; no bytes reach the node", read_client_refuses(r) &&
          zw_mock_request_count(n.mock) == before);
    CHECK("the zclassicd read allowlist holds none of the Send calls; the gated check names exactly them and lets "
          "z_sendmany out only from the confirmed send's runner", method_tables_hold());
    CHECK("the check client reads the operation status against zclassicd and still cannot send",
          check_client_reads_only(r, n.mock));
    zw_endpoint_wipe(&r->ep);
    free(r);
    node_down(&n);
}

/* ---- the page ---- */

struct page {
    struct node n;
    struct gui_window *win;
    struct gui_tree *t;
    struct gui_ui *ui;
    struct zw_send *s;
    struct zw_send_env env;
    int shots;
    char dir[200];   /* the page's record store folder */
    char store[600]; /* this node's record in it */
};

static void page_frame(struct page *p, const char *shot)
{
    zw_send_sync(p->s, &p->env);
    zw_shell_build(p->t, &p->n.m, ZW_SCREEN_SEND);
    char err[96];
    if (!gui_tree_end(p->t, err, sizeof(err))) printf("    tree: %s\n", err);
    gui_ui_rebind(p->ui);
    zw_model_publish(&p->n.m, p->ui, NOW_S);
    int32_t w, h;
    gui_window_size(p->win, &w, &h, NULL);
    gui_ui_layout(p->ui, w, h);
    struct gui_cpu_frame f;
    gui_cpu_acquire(p->win, &f);
    struct gui_surface surf = gui_surface_from_frame(&f);
    gui_ui_paint(p->ui, &surf, NULL, 0);
    const char *dir = getenv("ZW_SEND_SHOTS");
    if (dir && dir[0] && shot) {
        char path[600];
        snprintf(path, sizeof(path), "%s/%02d_%s.png", dir, ++p->shots, shot);
        CHECK(path, gui_frame_write_png(&f, path));
    }
}

static bool page_up(struct page *p, const char *scenario, bool legacy, float scale)
{
    memset(p, 0, sizeof(*p));
    p->win = headless();
    if (!p->win || !node_up(&p->n, scenario, scenario, legacy)) return false;
    gui_headless_set_size(p->win, (int32_t)(1100 * scale), (int32_t)(720 * scale), scale);
    p->t = gui_tree_new();
    p->ui = gui_ui_new(p->t);
    p->s = zw_send_new();
    if (!p->t || !p->ui || !p->s) return false;
    gui_ui_set_window(p->ui, p->win);
    gui_ui_set_scale(p->ui, scale);
    zw_home_sources(p->ui, &p->n.m);
    p->n.m.send = p->s;
    p->env = (struct zw_send_env){ p->win, p->ui, &p->n.m, &p->n.opt, NOW_S };
    /* A fresh record store per scenario: this node's record starts absent. */
    char id[ZW_NODE_ID_MAX];
    snprintf(p->dir, sizeof(p->dir), TMP "/st_%s", scenario);
    mkdirs(p->dir);
    zw_send_node_identity(&p->n.m, id, sizeof(id));
    zw_send_store_path(p->dir, id, p->store, sizeof(p->store));
    remove(p->store);
    zw_send_open_store(p->s, p->dir);
    page_frame(p, NULL);
    return true;
}

/* A restart: a new page state on the same store and node. */
static void page_restart(struct page *p)
{
    zw_send_free(p->s);
    p->s = zw_send_new();
    p->n.m.send = p->s;
    zw_send_open_store(p->s, p->dir);
}

static void page_down(struct page *p)
{
    zw_send_free(p->s);
    p->n.m.send = NULL;
    gui_ui_free(p->ui);
    gui_tree_free(p->t);
    if (p->n.mock) node_down(&p->n);
    if (p->win) gui_window_close(p->win);
    memset(p, 0, sizeof(*p));
}

static void act(struct page *p, const char *name, const char *shot)
{
    struct zw_send_out out;
    zw_send_action(p->s, &p->env, name, &out);
    page_frame(p, shot);
}

static void type(struct page *p, const char *id, const char *text)
{
    gui_ui_input_set(p->ui, id, text);
    page_frame(p, NULL);
}

static bool press_enter(struct page *p)
{
    struct gui_event ev = { .type = GUI_EV_KEY, .key = { GUI_KEY_ENTER, 0, true, false } };
    struct gui_action a;
    if (!gui_ui_event(p->ui, &ev, &a)) return false;
    act(p, a.name, NULL);
    return true;
}

static bool has_node(const struct page *p, const char *id) { return gui_tree_find(p->t, id) >= 0; }

static bool node_disabled(const struct page *p, const char *id)
{
    int at = gui_tree_find(p->t, id);
    return at >= 0 && (p->t->nodes[at].flags & GUI_F_DISABLED);
}

static bool node_style(const struct page *p, const char *id, enum gui_style s)
{
    int at = gui_tree_find(p->t, id);
    return at >= 0 && p->t->nodes[at].style == s;
}

static const char *node_label(const struct page *p, const char *id)
{
    int at = gui_tree_find(p->t, id);
    return at < 0 ? "" : gui_tree_text(p->t, &p->t->nodes[at]);
}

/* The confirm dialog wraps a z-address into two halves. A t-address stays whole. */
static void shown_address(const char *addr, char *out, size_t cap)
{
    size_t n = strlen(addr), mid = n / 2;
    if (addr[0] != 'z') snprintf(out, cap, "%s", addr);
    else snprintf(out, cap, "%.*s\n%s", (int)mid, addr, addr + mid);
}

/* Click the text the dialog drew and copy it. want is the address as shown. */
static bool text_copies(struct page *p, const char *id, const char *want)
{
    int at = gui_tree_find(p->t, id);
    struct gui_node *n;
    struct gui_action hit;
    struct gui_event click = { .type = GUI_EV_MOUSE_BUTTON };
    struct gui_event key = { .type = GUI_EV_KEY, .mods = GUI_MOD_CTRL };
    char clip[2 * ZW_ADDR_MAX];
    size_t nclip;
    const char *shown;
    if (at < 0 || !want) return false;
    n = &p->t->nodes[at];
    shown = gui_tree_text(p->t, n);
    if (!(n->flags & GUI_F_FOCUSABLE) || !(n->flags & GUI_F_SELECTABLE)) return false;
    if (!shown || strcmp(shown, want) != 0 || n->frame.w < 1 || n->frame.h < 1) return false;
    click.button.x = n->frame.x + n->frame.w / 2;
    click.button.y = n->frame.y + n->frame.h / 2;
    click.button.button = 1;
    click.button.down = true;
    click.button.clicks = 1;
    (void)gui_ui_event(p->ui, &click, &hit);
    if (strcmp(p->ui->focus, id) != 0) return false;
    key.key.key = GUI_KEY_C;
    key.key.down = true;
    (void)gui_ui_event(p->ui, &key, &hit);
    nclip = gui_clipboard_get_text(p->win, clip, sizeof(clip));
    return nclip == strlen(want) && !strcmp(clip, want);
}

/* Empty page, the first validation, then a filled de-shield form. */
static void page_review(struct page *p)
{
    page_frame(p, "send_empty");
    CHECK("default pay-from is the z-address with the most", !strcmp(zw_send_form(p->s)->from, Z0));
    CHECK("available to send: confirmed, with the confirming part",
          strstr(p->s->view.avail, "12.5 ZCL (+0.25 ZCL confirming)") != NULL);
    act(p, "send.review", "send_error_recipient");
    CHECK("review with no recipient: Transaction Error, Recipient Address is Invalid",
          !strcmp(zw_send_dialog_title(p->s), "Transaction Error") &&
          strstr(p->s->dlg_body, "Recipient Address is Invalid") && has_node(p, "s_err"));
    act(p, "send.close", NULL);
    type(p, "s_addr1", T1);
    type(p, "s_amt1", "1.5");
    CHECK("valid address border; memo button off for a t-address; de-shield badge",
          node_style(p, "s_addr1", GS_INPUT_VALID) && node_disabled(p, "s_memo1") &&
          p->s->view.badge_style == GS_BADGE_DANGER);
    page_frame(p, "send_filled_deshield");
}

/* The confirm dialog: Cancel is the default and has focus. */
static void page_confirm(struct page *p)
{
    act(p, "send.review", "send_confirm_deshield");
    int at = gui_tree_find(p->t, "sc_send");
    CHECK("confirm dialog: de-shield title, Cancel focused, the send button names the amount and is not default",
          has_node(p, "s_conf") && !strcmp(zw_send_dialog_title(p->s), "Confirm DE-SHIELD (public) transaction") &&
          !strcmp(p->ui->focus, "sc_cancel") && strstr(node_label(p, "sc_send"), "Send 1.5 ZCL") && at >= 0 &&
          !(p->t->nodes[at].flags & GUI_F_DEFAULT));
    CHECK("the From address is shown whole", strstr(node_label(p, "sc_from_addr"), "qpq6d8g") != NULL);
    char from_shown[2 * ZW_ADDR_MAX], to_shown[2 * ZW_ADDR_MAX];
    shown_address(Z0, from_shown, sizeof from_shown);
    shown_address(T1, to_shown, sizeof to_shown);
    CHECK("clicking the confirm From address copies it", text_copies(p, "sc_from_addr", from_shown));
    CHECK("clicking the confirm recipient copies it", text_copies(p, "sc_to1_a", to_shown));
    gui_ui_focus(p->ui, "sc_cancel");
    CHECK("Enter in the confirm dialog cancels; nothing is sent",
          press_enter(p) && p->s->dlg == ZW_DLG_NONE && !p->s->runner);
}

/* De-shield acknowledgement, one send however often it is confirmed, the card. */
static void page_explorer_network(struct page *p)
{
    struct zw_model *m = &p->n.m;
    CHECK("a mainnet payment card exposes the mainnet explorer", has_node(p, "s_card_view"));
    uint32_t main_key = zw_send_structure_key(p->s);
    snprintf(m->chain.chain, sizeof(m->chain.chain), "ironwood-rel2");
    m->testnet = false; /* An ordinary connection can report the private chain. */
    page_frame(p, NULL);
    CHECK("the reported Ironwood chain removes the explorer even on an ordinary connection",
          !has_node(p, "s_card_view") && main_key != zw_send_structure_key(p->s));
    p->s->card_txid[0] = 0; /* A regression must never launch a browser during the fixture. */
    struct zw_send_out out;
    zw_send_action(p->s, &p->env, "send.card.explorer", &out);
    CHECK("a stale explorer action is refused at dispatch",
          !strcmp(out.msg, "No block explorer is available for this transaction."));
    snprintf(m->chain.chain, sizeof(m->chain.chain), "main");
    p->s->card_mainnet = false;
    page_frame(p, NULL);
    CHECK("returning to mainnet cannot expose the explorer for another network's payment",
          !has_node(p, "s_card_view"));
}

static void page_send(struct page *p)
{
    act(p, "send.review", NULL);
    act(p, "send.confirm.go", "send_deshield_ack");
    CHECK("de-shield needs the extra acknowledgement, default No",
          !strcmp(zw_send_dialog_title(p->s), "De-shield to a public address?") && !strcmp(p->ui->focus, "sd_no") &&
          !p->s->runner);
    act(p, "send.deshield.yes", "send_sending");
    act(p, "send.deshield.yes", NULL);
    act(p, "send.confirm.go", NULL);
    CHECK("confirmed once: the runner started, the form cleared, repeats do nothing",
          p->s->runner && !zw_send_form(p->s)->to[0].addr[0] && p->s->dlg == ZW_DLG_NONE);
    struct zw_send_out out = { .dirty = false };
    for (int i = 0; i < 400 && !p->s->card; i++) {
        platform_sleep_ms(10); /* real-clock: the runner talks to the mock node */
        zw_send_wake(p->s, &p->env, &out);
    }
    page_frame(p, "send_sent_card");
    /* The short status text and its transaction actions refer to the same payment. */
    CHECK("sent: the card with the whole txid, and a short txid status message", p->s->card && has_node(p, "s_card") &&
          !strcmp(p->s->card_txid, TX) &&
          !strcmp(out.msg, "Tx submitted, txid 5e5e5e5e\xE2\x80\xA6" "5e5e5e5e (Copy txid on the Send page)"));
    CHECK("the submission carries its original txid, chain and endpoint",
          !strcmp(out.submitted.txid, TX) && !strcmp(out.submitted.chain, "main") &&
          !strcmp(out.submitted.endpoint, p->s->bound_endpoint));
    /* The bytes the node received are the plan the confirm dialog showed
     * (from the page's own fields), sent once however often it was confirmed. */
    CHECK("the node received exactly 1 z_sendmany, carrying the confirmed plan and a key",
          zw_mock_calls(p->n.mock, "z_sendmany") == 1 &&
          zw_mock_saw(p->n.mock, "\"params\":[\"" Z0 "\",[{\"address\":\"" T1 "\",\"amount\":\"1.5\"}],1,0.0001,\"zq-") &&
          !p->s->pend.active);
}

/* ---- the UNKNOWN OUTCOME state on the page ---- */

static void wait_runner(struct page *p, struct zw_send_out *out)
{
    for (int i = 0; i < 500 && (zw_send_busy(p->s) || p->s->checker); i++) {
        platform_sleep_ms(10); /* real-clock: the runner talks to the mock node */
        zw_send_wake(p->s, &p->env, out);
    }
    zw_send_wake(p->s, &p->env, out);
    page_frame(p, NULL);
}

/* Fill a private z->z payment and confirm it (through the gate if shown). */
static void page_confirm_private(struct page *p)
{
    type(p, "s_addr1", Z1);
    type(p, "s_amt1", "1.5");
    act(p, "send.review", NULL);
    if (p->s->dlg == ZW_DLG_SYNC_GATE) act(p, "send.gate.yes", NULL);
    act(p, "send.confirm.go", NULL);
}

static unsigned sends_of(const struct page *p) { return zw_mock_calls(p->n.mock, "z_sendmany"); }

static void check_named(const char *label, const char *what, bool cond)
{
    char name[240];
    snprintf(name, sizeof(name), "%s: %s", label, what);
    CHECK(name, cond);
}

static bool unknown_box_shown(const struct page *p)
{
    return zw_send_unknown(p->s) && p->s->dlg == ZW_DLG_UNKNOWN && has_node(p, "s_unk") &&
           !strstr(p->s->dlg_body, "try again") && strstr(p->s->dlg_body, "may have been sent") &&
           strstr(p->s->dlg_detail, "Payment key: zq-") && !strcmp(p->ui->focus, "su_close");
}

/* Review again, a stale confirm, Check again and leaving the page send nothing. */
static void unknown_retries(struct page *p, const char *label)
{
    struct zw_send_out out = { .dirty = false };
    act(p, "send.close", NULL);
    page_confirm_private(p); /* Review again with the same payment */
    act(p, "send.confirm.go", NULL);
    act(p, "send.deshield.yes", NULL);
    check_named(label, "Review again opens the unknown box, never the confirm dialog; 0 more calls",
                p->s->dlg == ZW_DLG_UNKNOWN && sends_of(p) == 1 && has_node(p, "s_unknown"));
    act(p, "send.unknown.check", NULL);
    wait_runner(p, &out);
    check_named(label, "Check again reads status only and stays unknown; 0 more calls",
                zw_send_unknown(p->s) && !p->s->checker && sends_of(p) == 1);
    char err[96];
    zw_shell_build(p->t, &p->n.m, ZW_SCREEN_HOME); /* another page, then Send again */
    gui_tree_end(p->t, err, sizeof(err));
    page_frame(p, NULL);
    check_named(label, "leaving the page and coming back keeps the banner",
                zw_send_unknown(p->s) && has_node(p, "s_unknown"));
}

/* A restart: a new page state reads the record from the store. The box
 * carries its text as soon as the record is loaded (it was blank). */
static void unknown_restart(struct page *p, const char *label)
{
    page_restart(p);
    bool loaded = zw_send_bind(p->s, &p->env);
    check_named(label, "after a restart the unknown-outcome box opens with its title, text and details",
                loaded && p->s->dlg == ZW_DLG_UNKNOWN && !strcmp(p->s->dlg_title, "Payment may have been sent") &&
                strstr(p->s->dlg_body, "may have been sent") && strstr(p->s->dlg_detail, "Payment key: zq-"));
    page_frame(p, NULL);
    check_named(label, "and it is drawn with Close focused", has_node(p, "s_unk") && !strcmp(p->ui->focus, "su_close"));
    act(p, "send.close", NULL);
    page_confirm_private(p);
    check_named(label, "after a restart it is still unknown, with its key; 0 more calls",
                zw_send_unknown(p->s) && p->s->dlg == ZW_DLG_UNKNOWN && !strncmp(p->s->pend.key, "zq-", 3) &&
                sends_of(p) == 1);
}

/* Only the separate, deliberate acknowledgement ends it. */
static void unknown_ack(struct page *p, const char *label)
{
    act(p, "send.unknown.ack", NULL);
    bool asked = p->s->dlg == ZW_DLG_ACK && !strcmp(p->ui->focus, "sk_no");
    check_named(label, "Enter on 'Are you sure this payment was not sent?' answers No",
                asked && press_enter(p) && zw_send_unknown(p->s));
    act(p, "send.unknown.ack", NULL);
    act(p, "send.ack.yes", NULL);
    act(p, "send.review", NULL);
    if (p->s->dlg == ZW_DLG_SYNC_GATE) act(p, "send.gate.yes", NULL);
    struct zw_pending gone;
    check_named(label, "acknowledged: the record is erased and a new review reaches the confirm dialog",
                !p->s->pend.active && !zw_pending_load(&gone, p->store) && p->s->dlg == ZW_DLG_CONFIRM &&
                sends_of(p) == 1);
}

/* A retry after an unknown outcome sends nothing: Review, a stale confirm,
 * Check again, leaving the page and a restart all keep it unknown. */
static void page_unknown_retry(const char *scenario, bool legacy, const char *label)
{
    struct page p;
    struct zw_send_out out = { .dirty = false };
    if (!page_up(&p, scenario, legacy, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    page_confirm_private(&p);
    wait_runner(&p, &out);
    check_named(label, "the page says the payment may have been sent (not 'couldn't send'), 1 call",
                unknown_box_shown(&p) && sends_of(&p) == 1);
    unknown_retries(&p, label);
    unknown_restart(&p, label);
    unknown_ack(&p, label);
    page_down(&p);
}

/* After "Check again": sent (the card, the record gone) or still unknown
 * (no card, the record kept); the node was asked for the transaction and
 * its mempool once each, and only the one z_sendmany went out. */
static bool check_outcome(struct page *p, bool sent)
{
    struct zw_pending rec;
    bool asked = zw_mock_calls(p->n.mock, "gettransaction") == 1 && zw_mock_calls(p->n.mock, "getrawmempool") == 1;
    bool shown = sent ? p->s->card && !strcmp(p->s->card_txid, TX) : !p->s->card;
    return asked && shown && zw_send_unknown(p->s) != sent && zw_pending_load(&rec, p->store) != sent &&
           sends_of(p) == 1;
}

/* "Check again" on a Z23 outcome_unknown: SENT only when the node shows the
 * transaction in its mempool (getrawmempool) or a block; a transaction the
 * wallet merely holds (gettransaction confirmations 0) stays unknown. */
static void page_check_z23(const char *scenario, bool in_mempool)
{
    struct page p;
    struct zw_send_out out = { .dirty = false };
    if (!page_up(&p, scenario, false, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    page_confirm_private(&p);
    wait_runner(&p, &out);
    bool unknown = zw_send_unknown(p.s) && !strcmp(p.s->pend.txid, TX);
    act(&p, "send.unknown.check", NULL);
    wait_runner(&p, &out);
    CHECK(in_mempool ? "Check again finds the transaction in the mempool: the Sent card, the record erased, "
                       "1 z_sendmany"
                     : "Check again: held by the wallet (confirmations 0) but in no block or mempool stays unknown; "
                       "the record stays, 1 z_sendmany",
          unknown && check_outcome(&p, in_mempool));
    page_down(&p);
}

/* This node's record as an earlier session left it. */
static bool put_record(struct page *p, const char *path, const char *node, const char *chain, const char *opid)
{
    struct zw_pending r;
    memset(&r, 0, sizeof(r));
    r.keyed = r.finished = true;
    snprintf(r.node, sizeof(r.node), "%s", node);
    snprintf(r.chain, sizeof(r.chain), "%s", chain);
    snprintf(r.key, sizeof(r.key), "zq-RECORDEDKEY000000000000000000000");
    snprintf(r.opid, sizeof(r.opid), "%s", opid);
    snprintf(r.from, sizeof(r.from), "%s", Z0);
    r.n = 2;
    snprintf(r.to[0], sizeof(r.to[0]), "%s", T1);
    snprintf(r.to[1], sizeof(r.to[1]), "%s", T2);
    r.amount[0] = 150000000;
    r.amount[1] = 100000000;
    r.fee = ZW_DEFAULT_FEE;
    r.started_s = NOW_S;
    snprintf(r.reason, sizeof(r.reason), "The wallet closed before it knew what happened to this payment.");
    zw_send_endpoint_identity(&p->n.m, r.endpoint);
    return zw_pending_save(&r, path);
}

static bool own_record(struct page *p, const char *opid)
{
    char id[ZW_NODE_ID_MAX];
    zw_send_node_identity(&p->n.m, id, sizeof(id));
    return put_record(p, p->store, id, p->n.m.chain.chain, opid);
}

/* BLOCKER: after a restart the node no longer knows the operation and its
 * journal has no row. That is no proof: the check stays unknown, keeps the
 * record and sends nothing. */
static void page_check_absent(void)
{
    struct page p;
    struct zw_send_out out = { .dirty = false };
    if (!page_up(&p, "send_check_absent", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    bool put = own_record(&p, OPID);
    page_restart(&p);
    page_frame(&p, NULL);
    bool unknown = put && zw_send_unknown(p.s);
    act(&p, "send.close", NULL);
    act(&p, "send.unknown.check", NULL);
    wait_runner(&p, &out);
    struct zw_pending rec;
    CHECK("Check again with an unknown operation ([] queue, [] journal) stays unknown: no 'not sent', the record "
          "stays, 0 z_sendmany", unknown && zw_mock_calls(p.n.mock, "z_getoperationstatus") == 1 &&
          zw_mock_calls(p.n.mock, "z_listsendjournal") == 1 && zw_send_unknown(p.s) &&
          strcmp(p.s->dlg_title, "This payment was not sent") && zw_pending_load(&rec, p.store) &&
          !strcmp(rec.opid, OPID) && sends_of(&p) == 0);
    act(&p, "send.close", NULL);
    page_confirm_private(&p);
    CHECK("and a new payment still meets the unknown-outcome box, never the confirm dialog",
          p.s->dlg == ZW_DLG_UNKNOWN && sends_of(&p) == 0);
    page_down(&p);
}

static bool mined_record_resolved(struct page *p, const char *txid, unsigned before)
{
    struct zw_pending rec;
    return p->s->card && !strcmp(p->s->card_txid, txid) && !zw_send_unknown(p->s) &&
           zw_mock_calls(p->n.mock, "gettransaction") == before + 1 && sends_of(p) == 0 &&
           !zw_pending_load(&rec, p->store);
}

static bool coincident_payment_unresolved(struct page *p, unsigned before)
{
    struct zw_pending rec;
    return zw_send_unknown(p->s) && !p->s->card && zw_pending_load(&rec, p->store) &&
           !strcmp(rec.opid, OPID) && !rec.txid[0] && sends_of(p) == 0 &&
           zw_mock_calls(p->n.mock, "gettransaction") == before;
}

/* The same mined payment can appear in history before or after restart.
 * Only a txid already bound to the operation may identify it. */
static void page_check_history(bool bound)
{
    static const char mined[] = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
    struct page p;
    struct zw_send_out out = { .dirty = false };
    if (!page_up(&p, "send_check_history", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    struct zw_pending rec;
    bool put = own_record(&p, OPID) && zw_pending_load(&rec, p.store);
    if (put && bound) {
        snprintf(rec.txid, sizeof(rec.txid), "%s", mined);
        put = zw_pending_save(&rec, p.store);
    }
    page_restart(&p);
    page_frame(&p, NULL);
    act(&p, "send.close", NULL);
    unsigned before = zw_mock_calls(p.n.mock, "gettransaction");
    act(&p, "send.unknown.check", NULL);
    wait_runner(&p, &out);
    if (bound) {
        CHECK("the operation's recorded txid is mined: show Sent and remove its record",
              put && mined_record_resolved(&p, mined, before));
    } else {
        CHECK("a mined payment with coincident recipients, amounts and time leaves the original operation unknown",
              put && coincident_payment_unresolved(&p, before));
    }
    page_down(&p);
}

enum endpoint_case { OLD_RECORD, PORT_CHANGED, SUFFIX_CHANGED };

static bool prepare_endpoint_record(struct page *p, enum endpoint_case boundary)
{
    struct zw_pending rec;
    if (!own_record(p, OPID) || !zw_pending_load(&rec, p->store)) return false;
    if (boundary == OLD_RECORD) {
        rec.endpoint[0] = 0;
        return zw_pending_save(&rec, p->store);
    }
    if (boundary == PORT_CHANGED) p->n.m.port ^= 1;
    else if (boundary == SUFFIX_CHANGED) p->n.m.datadir[249] = 'b';
    return true;
}

static bool endpoint_record_preserved(struct page *p, const char *endpoint, unsigned before)
{
    struct zw_pending rec;
    return zw_send_unknown(p->s) && !p->s->checker && zw_pending_load(&rec, p->store) &&
           !strcmp(rec.opid, OPID) && !strcmp(rec.endpoint, endpoint) &&
           zw_mock_request_count(p->n.mock) == before && sends_of(p) == 0;
}

static void page_endpoint_check(enum endpoint_case boundary)
{
    struct page p;
    if (!page_up(&p, "send_check_absent", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    if (boundary == SUFFIX_CHANGED) {
        memset(p.n.m.datadir, 'a', 250);
        p.n.m.datadir[250] = 0;
    }
    char id[ZW_NODE_ID_MAX], original[65], current[65];
    zw_send_node_identity(&p.n.m, id, sizeof(id));
    zw_send_store_path(p.dir, id, p.store, sizeof(p.store));
    zw_send_endpoint_identity(&p.n.m, original);
    bool put = prepare_endpoint_record(&p, boundary);
    zw_send_endpoint_identity(&p.n.m, current);
    page_restart(&p);
    page_frame(&p, NULL);
    unsigned before = zw_mock_request_count(p.n.mock);
    act(&p, "send.unknown.check", NULL);
    CHECK("an older or mismatched endpoint stays unresolved without contacting a node",
          put && !strcmp(p.s->bound, id) && strlen(original) == 64 && strlen(current) == 64 &&
          (boundary == OLD_RECORD || strcmp(original, current)) &&
          endpoint_record_preserved(&p, boundary == OLD_RECORD ? "" : original, before));
    remove(p.store);
    page_down(&p);
}

static void page_conflicting_evidence(const char *scenario, const char *expected_txid)
{
    struct page p;
    struct zw_send_out out = { .dirty = false };
    if (!page_up(&p, scenario, false, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    page_confirm_private(&p);
    for (unsigned read = 1; read <= 2; read++) {
        if (read == 2) act(&p, "send.unknown.check", NULL);
        wait_runner(&p, &out);
        struct zw_pending rec;
        CHECK("contradictory reports keep the operation unknown during polling and Check again",
              zw_send_unknown(p.s) && !p.s->card && zw_pending_load(&rec, p.store) &&
              strstr(rec.reason, "conflicting") && !strcmp(rec.opid, OPID) && !strcmp(rec.txid, expected_txid) &&
              zw_mock_calls(p.n.mock, "z_getoperationstatus") == read &&
              zw_mock_calls(p.n.mock, "z_listsendjournal") == read && sends_of(&p) == 1);
    }
    page_down(&p);
}

/* LIVE 1: a record names its node; on any other node it is left alone and
 * noted, and does not block or get checked. */
static void page_other_node(void)
{
    struct page p;
    char other[600];
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    const char *node = "zclassicd regtest C:/elsewhere/regtest-dd";
    zw_send_store_path(p.dir, node, other, sizeof(other));
    bool put = put_record(&p, other, node, "regtest", OPID);
    page_restart(&p);
    page_frame(&p, NULL);
    CHECK("a record of another node (regtest) is not loaded here: no unknown state, a notice names its node",
          put && !zw_send_unknown(p.s) && has_node(&p, "s_other") && strstr(p.s->view.other, "regtest") &&
          strstr(p.s->view.other, "elsewhere"));
    page_confirm_private(&p);
    struct zw_send_out out = { .dirty = false };
    wait_runner(&p, &out);
    struct zw_pending rec;
    CHECK("it does not block this node's payments, is never checked here, and stays on disk",
          p.s->card && sends_of(&p) == 1 && zw_mock_calls(p.n.mock, "z_listsendjournal") == 0 &&
          zw_pending_load(&rec, other) && !strcmp(rec.node, node));
    page_down(&p);
    remove(other);
}

/* A second window on the same node may look but not send. */
static void page_second_window(void)
{
    struct page p;
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    struct zw_send *first = p.s;
    p.s = zw_send_new();
    p.n.m.send = p.s;
    zw_send_open_store(p.s, p.dir);
    page_frame(&p, NULL);
    page_confirm_private(&p);
    CHECK("a second wallet window on the same node holds no lock: Review says so, 0 z_sendmany",
          p.s->locked_out && !first->locked_out && p.s->dlg == ZW_DLG_INFO &&
          !strcmp(p.s->dlg_title, "Another wallet window is open") && sends_of(&p) == 0);
    zw_send_free(p.s);
    p.s = first;
    p.n.m.send = first;
    page_down(&p);
}

/* The record must be on disk before anything is sent. */
static void page_record_unwritable(void)
{
    struct page p;
    char blocker[150];
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    snprintf(blocker, sizeof(blocker), "%.120s/not_a_folder", p.dir);
    write_file(p.dir, "not_a_folder", "x");
    snprintf(p.dir, sizeof(p.dir), "%s/sub", blocker); /* under a file: nothing can be created */
    page_restart(&p);
    page_frame(&p, NULL);
    page_confirm_private(&p);
    CHECK("the record cannot be written: 'Couldn't send', why, no runner, 0 z_sendmany",
          p.s->dlg == ZW_DLG_ERROR && strstr(p.s->dlg_body, "could not write") && !p.s->runner &&
          !p.s->pend.active && sends_of(&p) == 0);
    zw_send_free(p.s);
    p.s = zw_send_new(); /* no store folder at all (no LOCALAPPDATA or HOME) */
    p.n.m.send = p.s;
    zw_send_open_store(p.s, "");
    page_frame(&p, NULL);
    page_confirm_private(&p);
    CHECK("no folder for records: 'Couldn't send', why, 0 z_sendmany",
          p.s->dlg == ZW_DLG_ERROR && strstr(p.s->dlg_body, "no folder") && !p.s->runner && sends_of(&p) == 0);
    page_down(&p);
    remove(blocker);
}

/* The runner has ended UNKNOWN but its wake was not handled yet: Review and a
 * stale confirm must not start a second payment or replace the record. */
static void page_finished_unwoken(void)
{
    struct page p;
    if (!page_up(&p, "send_bad_answer", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    page_confirm_private(&p);
    char key[ZW_SEND_KEY_MAX];
    snprintf(key, sizeof(key), "%s", p.s->pend.key);
    for (int i = 0; i < 500 && p.s->runner && !zw_sender_finished(p.s->runner); i++)
        platform_sleep_ms(10); /* real-clock: the runner talks to the mock node; no wake is handled */
    page_confirm_private(&p);
    bool review_held = p.s->dlg == ZW_DLG_INFO && !strcmp(p.s->dlg_title, "A payment is still being sent");
    act(&p, "send.close", NULL);
    p.s->pending = p.s->form; /* a confirm dialog that was already open */
    p.s->pending_cat = ZW_CAT_PRIVATE;
    p.s->dlg = ZW_DLG_CONFIRM;
    act(&p, "send.confirm.go", NULL);
    struct zw_send_out out = { .dirty = false };
    wait_runner(&p, &out);
    struct zw_pending rec;
    CHECK("between the runner's end and its wake: Review waits, a stale confirm sends nothing, the record keeps "
          "the first payment's key; 1 z_sendmany", review_held && sends_of(&p) == 1 && zw_send_unknown(p.s) &&
          !strcmp(p.s->pend.key, key) && zw_pending_load(&rec, p.store) && !strcmp(rec.key, key));
    page_down(&p);
}

/* BLOCKER (third review): the runner has ended but its wake is not handled
 * yet, and the connection moves to another node that keeps its own
 * unresolved record. A render must not move the binding: the payment's
 * record stays bound to the first node, a notice says why, Review is
 * refused. The wake then resolves only the first node's payment, and only
 * after it does the page move to the other node, whose record is untouched. */
#define HELD_NOTE "now connected to another node"
#define OTHER_OPID "opid-of-the-other-node"

/* The record on disk at path, as written by whom it names. */
static bool record_is(const char *path, const char *key, const char *node, const char *opid)
{
    struct zw_pending r;
    if (!zw_pending_load(&r, path)) return false;
    return !strcmp(r.key, key) && !strcmp(r.node, node) && (!opid || (!strcmp(r.opid, opid) && !r.txid[0]));
}

/* The page still sends through first: bound to it, the payment in flight
 * with its key, the notice shown. */
static bool held_on(const struct page *p, const char *first, const char *key)
{
    const struct zw_pending *r = &p->s->pend;
    bool bound = !strcmp(p->s->bound, first) && !strcmp(p->s->store, p->store);
    bool flying = r->active && !r->finished && !strcmp(r->key, key) && !strcmp(r->node, first);
    return bound && flying && has_node(p, "s_other") && strstr(p->s->view.other, HELD_NOTE);
}

static void wait_runner_end(struct page *p)
{
    for (int i = 0; i < 500 && p->s->runner && !zw_sender_finished(p->s->runner); i++)
        platform_sleep_ms(10); /* real-clock: the runner talks to the mock node; no wake is handled */
}

/* The wake lands: only the first node's payment is resolved (its record
 * keeps its key), then a render moves the page to the other node, whose
 * record is loaded untouched and still blocks a fresh send. */
static bool resolved_then_moved(struct page *p, const char *first, const char *moved, const char *key,
                                const char *other)
{
    struct zw_send_out out = { .dirty = false };
    wait_runner(p, &out);
    bool kept = record_is(p->store, key, first, NULL);
    bool untouched = record_is(other, "zq-RECORDEDKEY000000000000000000000", moved, OTHER_OPID);
    bool moved_now = !strcmp(p->s->bound, moved) && zw_send_unknown(p->s) && !strstr(p->s->view.other, HELD_NOTE) &&
                     !strcmp(p->s->pend.opid, OTHER_OPID);
    act(p, "send.close", NULL);
    page_confirm_private(p);
    return kept && untouched && moved_now && p->s->dlg == ZW_DLG_UNKNOWN;
}

static void page_bind_unwoken(void)
{
    struct page p;
    char other[600], first[ZW_NODE_ID_MAX], moved[ZW_NODE_ID_MAX], key[ZW_SEND_KEY_MAX];
    if (!page_up(&p, "send_bad_answer", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    zw_send_node_identity(&p.n.m, first, sizeof(first));
    page_confirm_private(&p);
    snprintf(key, sizeof(key), "%s", p.s->pend.key);
    wait_runner_end(&p);
    snprintf(p.n.m.datadir, sizeof(p.n.m.datadir), "%.100s/elsewhere", p.n.dir); /* the handover */
    zw_send_node_identity(&p.n.m, moved, sizeof(moved));
    zw_send_store_path(p.dir, moved, other, sizeof(other));
    bool put = put_record(&p, other, moved, p.n.m.chain.chain, OTHER_OPID) && strcmp(first, moved);
    page_frame(&p, NULL); /* a render before the wake */
    bool held = held_on(&p, first, key);
    page_confirm_private(&p);
    bool refused = p.s->dlg == ZW_DLG_INFO && !strcmp(p.s->dlg_title, "A payment is still being sent");
    act(&p, "send.close", NULL);
    CHECK("runner ended, wake not handled, the node changes, a render: the record stays bound to the first node "
          "with its key, a notice says so, Review is refused; 1 z_sendmany",
          put && held && refused && sends_of(&p) == 1);
    CHECK("the wake resolves only the first node's payment (its record keeps its key); the other node's record is "
          "still on disk and unknown with its own operation id; Review meets its unknown box; 1 z_sendmany",
          resolved_then_moved(&p, first, moved, key, other) && sends_of(&p) == 1);
    page_down(&p);
    remove(other);
}

/* Third review: the chain the identity is built from comes from the node the
 * model names. A handover to another node drops the previous node's chain
 * until the new node reports its own, so no transient wrong identity binds. */
static void sv_chain_of_endpoint(void)
{
    struct zw_model m;
    struct zw_result r;
    char id[ZW_NODE_ID_MAX];
    zw_model_init(&m, ZW_PROFILE_AUTO);
    memset(&r, 0, sizeof(r));
    r.kind = ZW_Q_CHAIN;
    r.profile = ZW_PROFILE_Z23;
    r.port = 8023;
    snprintf(r.datadir, sizeof(r.datadir), TMP "/dd_z23_node");
    snprintf(r.chain.chain, sizeof(r.chain.chain), "main");
    zw_model_apply(&m, &r);
    bool first = m.have_chain && !strcmp(m.chain.chain, "main");
    memset(&r, 0, sizeof(r));
    r.kind = ZW_Q_NET; /* the zclassicd node's first answer is not its chain */
    r.profile = ZW_PROFILE_ZCLASSICD;
    r.port = 18463;
    snprintf(r.datadir, sizeof(r.datadir), TMP "/dd_regtest_node");
    zw_model_apply(&m, &r);
    struct zw_send *s = zw_send_new();
    struct zw_send_env env = { NULL, NULL, &m, NULL, NOW_S };
    zw_send_open_store(s, TMP "/st_chain_of_endpoint");
    bool bound = zw_send_bind(s, &env) || s->bound[0];
    zw_send_node_identity(&m, id, sizeof(id));
    CHECK("after a handover the previous node's chain is dropped: the identity never says 'main' for the "
          "regtest node and nothing binds", first && !m.have_chain && !strstr(id, "main") && !bound);
    memset(&r, 0, sizeof(r));
    r.kind = ZW_Q_CHAIN;
    r.profile = ZW_PROFILE_ZCLASSICD;
    r.port = 18463;
    snprintf(r.datadir, sizeof(r.datadir), TMP "/dd_regtest_node");
    snprintf(r.chain.chain, sizeof(r.chain.chain), "regtest");
    CHECK("a reply queued before handover cannot set the replacement chain",
          !zw_model_apply(&m, &r) && !m.have_chain);
    r.generation = m.generation;
    zw_model_apply(&m, &r);
    zw_send_bind(s, &env);
    CHECK("its own chain then binds the record store to the right identity",
          m.have_chain && !strcmp(s->bound, "zclassicd regtest " TMP "/dd_regtest_node"));
    zw_send_free(s);
    zw_model_free(&m);
}

/* Third review nit: sending needs this window to hold the node's lock. A lock
 * that cannot be taken for any reason but another window (a folder without
 * locks, a lock file still being removed) refuses too, and is tried again. */
static bool refused_unlocked(const struct page *p)
{
    struct zw_pending rec;
    bool unlocked = p->s->lock == -1 && !p->s->locked_out;
    bool refused = p->s->dlg == ZW_DLG_ERROR && strstr(p->s->dlg_body, "lock file") && !p->s->runner;
    return unlocked && refused && !p->s->pend.active && !zw_pending_load(&rec, p->store);
}

static void page_lock_unavailable(void)
{
    struct page p;
    char lock[700], id[ZW_NODE_ID_MAX];
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    snprintf(p.dir, sizeof(p.dir), TMP "/st_nolock");
    mkdirs(p.dir);
    zw_send_node_identity(&p.n.m, id, sizeof(id));
    zw_send_store_path(p.dir, id, p.store, sizeof(p.store));
    remove(p.store);
    snprintf(lock, sizeof(lock), "%s.lock", p.store);
    remove(lock); /* POSIX keeps an earlier run's empty lock file */
    mkdirs(lock); /* a folder takes the lock file's name: no window holds it, and none can */
    page_restart(&p);
    page_frame(&p, NULL);
    page_confirm_private(&p);
    CHECK("no lock and no other window: 'Couldn't send' says why, no runner, no record, 0 z_sendmany",
          refused_unlocked(&p) && sends_of(&p) == 0);
    act(&p, "send.close", NULL);
    rmdir(lock);
    page_confirm_private(&p);
    struct zw_send_out out = { .dirty = false };
    wait_runner(&p, &out);
    CHECK("once the lock can be taken the next confirm takes it and sends; 1 z_sendmany",
          p.s->lock != -1 && p.s->card && sends_of(&p) == 1);
    page_down(&p);
    remove(lock);
}

static void wait_opid(struct page *p)
{
    struct zw_send_out out = { .dirty = false };
    for (int i = 0; i < 300 && !p->s->pend.opid[0]; i++) {
        platform_sleep_ms(10); /* real-clock: the runner talks to the mock node */
        zw_send_wake(p->s, &p->env, &out);
    }
}

static bool record_matches(const char *store)
{
    struct zw_pending rec;
    return zw_pending_load(&rec, store) && !strcmp(rec.opid, OPID) && !strncmp(rec.key, "zq-", 3) && rec.n == 1 &&
           !strcmp(rec.to[0], Z1) && rec.amount[0] == 150000000 && rec.node[0] && !strcmp(rec.chain, "main");
}

/* Closing during a send warns (default Keep); the record survives. */
static void page_close_mid_send(void)
{
    struct page p;
    struct zw_send_out out = { .dirty = false };
    if (!page_up(&p, "send_executing", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    page_confirm_private(&p);
    wait_opid(&p);
    bool warned = zw_send_close_requested(p.s, &p.env);
    page_frame(&p, "send_close_warning");
    CHECK("closing mid-send warns first; Keep the wallet open is the default", warned && p.s->dlg == ZW_DLG_QUIT &&
          has_node(&p, "s_quit") && !strcmp(p.ui->focus, "sq_keep") && zw_send_busy(p.s));
    CHECK("a second close request closes", !zw_send_close_requested(p.s, &p.env));
    zw_send_action(p.s, &p.env, "send.quit.yes", &out);
    CHECK("Close anyway asks the app to quit", out.quit);
    CHECK("the record of the payment is on disk, with its operation id, node and chain, before the window goes",
          record_matches(p.store));
    page_restart(&p); /* the window closes: the runner stops */
    page_frame(&p, NULL);
    CHECK("the next start shows it as of unknown outcome, with Check again; 1 call in all",
          zw_send_unknown(p.s) && p.s->dlg == ZW_DLG_UNKNOWN && strstr(p.s->dlg_detail, OPID) &&
          has_node(&p, "su_check") && sends_of(&p) == 1);
    page_down(&p);
    remove(p.store);
}

/* LIVE 5: the close warning follows the payment: it goes away once the
 * payment is sent. */
static void page_quit_follows(void)
{
    struct page p;
    struct zw_send_out out = { .dirty = false };
    if (!page_up(&p, "send_slow_success", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    page_confirm_private(&p);
    bool warned = zw_send_close_requested(p.s, &p.env) && p.s->dlg == ZW_DLG_QUIT;
    for (int i = 0; i < 500 && !p.s->card; i++) {
        platform_sleep_ms(10); /* real-clock: the runner talks to the mock node */
        zw_send_wake(p.s, &p.env, &out);
    }
    page_frame(&p, NULL);
    CHECK("the 'still being sent' warning closes when the payment is sent; the card shows",
          warned && p.s->card && p.s->dlg == ZW_DLG_NONE && !has_node(&p, "s_quit") && sends_of(&p) == 1);
    CHECK("and closing now needs no warning", !zw_send_close_requested(p.s, &p.env));
    page_down(&p);
}

/* A store file that cannot be read, or opened, still opens the unknown state. */
static void sv_store(void)
{
    char store[256];
    snprintf(store, sizeof(store), TMP "/store_bad.txt");
    write_file(TMP, "store_bad.txt", "z23-wallet pending payment v2\namt9=xx\n");
    struct zw_pending p;
    CHECK("an unreadable pending record is shown as a payment of unknown outcome",
          zw_pending_load(&p, store) && p.active && strstr(p.reason, "could not read"));
    write_file(TMP, "store_bad.txt", "z23-wallet pending payment v2\nchain=ironwood-rel3\nopid=example\n");
    CHECK("unrecognized hyphenated record chain remains unreadable",
          zw_pending_load(&p, store) && !p.opid[0] && strstr(p.reason, "could not read"));
    remove(store);
    CHECK("no file: nothing pending", !zw_pending_load(&p, store) && !p.active);
    snprintf(store, sizeof(store), TMP "/store_dir.txt");
    mkdirs(store);
    CHECK("a record that exists but cannot be opened (here a folder) is a payment of unknown outcome",
          zw_pending_load(&p, store) && p.active && strstr(p.reason, "could not read"));
    char a[600], b[600];
    CHECK("records are kept per node: another node or network gives another file",
          zw_send_store_path("d", "zclassicd main /dd", a, sizeof(a)) &&
          zw_send_store_path("d", "zclassicd regtest /dd", b, sizeof(b)) && strcmp(a, b) &&
          !strncmp(a, "d/send_pending_", 15));
}

static void page_beta15_lock(void)
{
    struct page p;
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("locked wallet page up", false); page_down(&p); return; }
    type(&p, "s_addr1", Z1);
    type(&p, "s_amt1", "1.5");
    p.n.m.have_info = true;
    p.n.m.info.reports_encryption = true;
    p.n.m.info.unlocked_until = 0;
    act(&p, "send.review", NULL);
    CHECK("locked beta15 wallet explains the refusal before review",
          !strcmp(zw_send_dialog_title(p.s), "Wallet locked") && !p.s->runner && sends_of(&p) == 0);
    act(&p, "send.close", NULL);
    p.n.m.info.unlocked_until = p.env.now_s + 1;
    act(&p, "send.review", NULL);
    CHECK("beta15 temporary unlock permits review", p.s->dlg == ZW_DLG_CONFIRM);
    p.env.now_s++;
    act(&p, "send.confirm.go", NULL);
    CHECK("unlock expiry during review refuses submission without creating a payment record",
          !strcmp(zw_send_dialog_title(p.s), "Wallet locked") && !p.s->pend.active &&
          !p.s->runner && sends_of(&p) == 0);
    page_down(&p);
}

static bool send_caption(const struct page *p, const char *id, const char *title)
{
    int at = gui_tree_find(p->t, id);
    const struct gui_node *cap;
    if (at < 0 || p->t->nodes[at].first == GUI_NONE) return false;
    cap = &p->t->nodes[p->t->nodes[at].first];
    return cap->style == GS_BACKUP_CAPTION && !strcmp(gui_tree_text(p->t, cap), title);
}

static bool send_card(const struct page *p, const char *id, const char *title)
{
    int at = gui_tree_find(p->t, id);
    const struct gui_node *n;
    if (at < 0) return false;
    n = &p->t->nodes[at];
    return n->style == GS_BACKUP_CARD && n->pad == 16 && n->gap == 10 && send_caption(p, id, title);
}

static bool send_cards(const struct page *p)
{
    int at = gui_tree_find(p->t, "s_page");
    int row = gui_tree_find(p->t, "s_r1");
    const struct gui_node *page, *panel;
    if (at < 0 || row < 0) return false;
    page = &p->t->nodes[at];
    panel = &p->t->nodes[row];
    return page->style == GS_BACKUP_PAGE && page->pad == 16 && page->gap == 12 &&
           send_card(p, "s_payfrom", "Pay from") && send_card(p, "s_sendto", "Send To") &&
           panel->style == GS_BACKUP_ROW && panel->pad == 12 && panel->gap == 8 &&
           send_caption(p, "s_r1", "Recipient 1");
}

static bool send_controls(const struct page *p)
{
    return node_style(p, "s_addr1", GS_BACKUP_INPUT) && node_style(p, "s_amt1", GS_BACKUP_INPUT) &&
           node_style(p, "s_fee", GS_BACKUP_INPUT) && node_style(p, "s_from", GS_BACKUP_BTN) &&
           node_style(p, "s_book1", GS_BACKUP_BTN) && node_style(p, "s_max1", GS_BACKUP_BTN) &&
           node_style(p, "s_add", GS_BACKUP_BTN) && node_style(p, "s_cancel", GS_BACKUP_BTN) &&
           node_style(p, "s_review", GS_BUTTON_PRIMARY);
}

static bool send_greenback(const struct page *p)
{
    return send_cards(p) && send_controls(p);
}

static void sv_page_flow(void)
{
    struct page p;
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    CHECK("Send rests on Greenback cards; valid and invalid borders stay in the checks below",
          send_greenback(&p));
    struct zw_chain original = p.n.m.chain;
    snprintf(p.n.m.chain.chain, sizeof(p.n.m.chain.chain), "test");
    page_frame(&p, NULL);
    CHECK("reported testnet updates recipient, fee and available funds on an ordinary endpoint",
          !p.n.m.testnet && !strcmp(node_label(&p, "s_r1_unit"), "ZCT") &&
          !strcmp(node_label(&p, "s_fee_unit"), "ZCT") && strstr(p.s->view.avail, "12.5 ZCT"));
    p.n.m.testnet = true;
    snprintf(p.n.m.chain.chain, sizeof(p.n.m.chain.chain), "regtest");
    page_frame(&p, NULL);
    CHECK("reported regtest uses ZCL for recipient, fee and available funds on a test endpoint",
          !strcmp(node_label(&p, "s_r1_unit"), "ZCL") && !strcmp(node_label(&p, "s_fee_unit"), "ZCL") &&
          strstr(p.s->view.avail, "12.5 ZCL"));
    p.n.m.testnet = false;
    p.n.m.chain = original;
    type(&p, "s_addr1", ZR);
    type(&p, "s_amt1", "0.1");
    CHECK("a regtest address pasted on mainnet paints the invalid field style",
          node_style(&p, "s_addr1", GS_INPUT_INVALID));
    act(&p, "send.review", NULL);
    CHECK("manual wrong-network review opens an error and never calls z_sendmany",
          p.s->dlg == ZW_DLG_ERROR && strstr(p.s->dlg_body, "connected main network") && sends_of(&p) == 0);
    act(&p, "send.close", NULL);
    type(&p, "s_addr1", "");
    type(&p, "s_amt1", "");
    page_review(&p);
    page_confirm(&p);
    page_send(&p);
    page_explorer_network(&p);
    page_down(&p);
}

static void page_recipient_network(void)
{
    struct page p;
    if (!page_up(&p, "home_synced", false, 1.0f)) {
        CHECK("native Send network fixture starts", false);
        page_down(&p);
        return;
    }
    type(&p, "s_addr1", ZR);
    CHECK("native mainnet paints a checksummed regtest recipient invalid",
          p.n.m.profile == ZW_PROFILE_Z23 && node_style(&p, "s_addr1", GS_INPUT_INVALID));
    snprintf(p.n.m.chain.chain, sizeof(p.n.m.chain.chain), "regtest");
    page_frame(&p, NULL);
    CHECK("changing the observed chain revalidates the same draft recipient",
          node_style(&p, "s_addr1", GS_INPUT_VALID));
    type(&p, "s_addr1", T1);
    CHECK("native regtest paints a mainnet transparent recipient invalid",
          node_style(&p, "s_addr1", GS_INPUT_INVALID));
    page_down(&p);
}

static void page_review_handover(void)
{
    struct page p;
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("handover page fixture", false); return; }
    type(&p, "s_addr1", T1);
    type(&p, "s_amt1", "1.5");
    act(&p, "send.review", NULL);
    CHECK("review is bound before a node handover", p.s->dlg == ZW_DLG_CONFIRM && p.s->review_bound);
    struct node replacement;
    if (!node_up(&replacement, "send_z23", "send_replacement", false)) {
        CHECK("replacement node starts", false);
        page_down(&p);
        return;
    }
    unsigned old_calls = zw_mock_request_count(p.n.mock);
    unsigned replacement_calls = zw_mock_request_count(replacement.mock);
    p.n.m.profile = replacement.m.profile;
    p.n.m.port = replacement.port;
    snprintf(p.n.m.datadir, sizeof(p.n.m.datadir), "%s", replacement.m.datadir);
    ++p.n.m.generation;
    p.env.o = &replacement.opt;
    act(&p, "send.confirm.go", NULL);
    CHECK("handover closes and invalidates the old confirmation", p.s->dlg == ZW_DLG_NONE && !p.s->review_bound);
    CHECK("handover clears the pending plan without starting a runner", !p.s->pending.n && !p.s->runner);
    CHECK("no commit reaches either the old or replacement node",
          zw_mock_request_count(p.n.mock) == old_calls && zw_mock_request_count(replacement.mock) == replacement_calls);
    node_down(&replacement);
    page_down(&p);
}

static void page_ux24_remove_and_memo(struct page *p)
{
    CHECK("memo button switches to Edit private note once saved",
          !strcmp(node_label(p, "s_memo1"), "Edit private note"));
    type(p, "s_addr1", T1);
    CHECK("orphaned memo on t-address enables Clear note and clears on click",
          !node_disabled(p, "s_memo1") && !strcmp(node_label(p, "s_memo1"), "Clear note"));
    act(p, "send.memo.1", NULL);
    CHECK("Clear note removes orphaned memo and disables memo button",
          !zw_send_form(p->s)->to[0].memo[0] && node_disabled(p, "s_memo1"));
    type(p, "s_addr1", Z1);
    act(p, "send.add", NULL);
    act(p, "send.add", NULL);
    type(p, "s_addr2", T1);
    type(p, "s_amt2", "0.5");
    type(p, "s_addr3", Z1);
    type(p, "s_amt3", "0.25");
    CHECK("multi-recipient shows Remove buttons",
          p->s->view.nrcpt == 3 && has_node(p, "s_rm1") && has_node(p, "s_rm2") && has_node(p, "s_rm3"));
    act(p, "send.remove.2", NULL);
    CHECK("removing middle recipient shifts row 3 into row 2 and preserves row 1",
          p->s->view.nrcpt == 2 && !strcmp(zw_send_form(p->s)->to[0].addr, Z1) &&
          !strcmp(zw_send_form(p->s)->to[0].amount, "1") &&
          !strcmp(zw_send_form(p->s)->to[1].addr, Z1) && !strcmp(zw_send_form(p->s)->to[1].amount, "0.25"));
    act(p, "send.remove.2", NULL);
    CHECK("removing last extra recipient returns to 1 row with no Remove button",
          p->s->view.nrcpt == 1 && !has_node(p, "s_rm1") && !strcmp(zw_send_form(p->s)->to[0].addr, Z1));
}

/* Syncing: the gate, a memo, a second recipient, Discard, a look-alike. */
static void page_syncing(struct page *p)
{
    type(p, "s_addr1", Z1);
    type(p, "s_amt1", "1");
    act(p, "send.review", "send_sync_gate");
    CHECK("syncing: the gate 'Wallet still syncing', default No",
          !strcmp(zw_send_dialog_title(p->s), "Wallet still syncing") && !strcmp(p->ui->focus, "sg_no") &&
          strstr(p->s->dlg_body, "Send anyway?"));
    CHECK("Enter on the gate answers No; nothing is sent",
          press_enter(p) && p->s->dlg == ZW_DLG_NONE && !p->s->runner);
    act(p, "send.memo.1", "send_memo");
    type(p, "s_memo_edit", "thanks for lunch");
    act(p, "send.memo.ok", "send_memo_preview");
    CHECK("memo for a z-address: kept and previewed",
          !strcmp(zw_send_form(p->s)->to[0].memo, "thanks for lunch") && has_node(p, "s_r1_memo"));
    page_ux24_remove_and_memo(p);
    act(p, "send.add", NULL);
    CHECK("Add Recipient adds a second box", has_node(p, "s_addr2") && p->s->view.nrcpt == 2);
    act(p, "send.cancel", "send_discard");
    CHECK("Cancel with typed input asks 'Discard this payment?' (default No)",
          !strcmp(zw_send_dialog_title(p->s), "Discard this payment?") && !strcmp(p->ui->focus, "sx_no"));
    act(p, "send.discard.yes", NULL);
    CHECK("Discard clears the form", !zw_send_form(p->s)->to[0].addr[0] && p->s->view.nrcpt == 1);
    type(p, "s_addr1", "t1KRqXXXXXXXXXXXXXXXXXXXXXXXXXZKcQB");
    page_frame(p, "send_lookalike");
    CHECK("look-alike warning under the field", p->s->view.look[0][0] && has_node(p, "s_r1_look"));
}

/* At 175%: the pay-from list, Send all, the not-connected box. */
static void page_from_and_max(struct page *p)
{
    act(p, "send.from", "send_from_popup_175");
    CHECK("pay-from list lists every funded address", has_node(p, "s_from_pop") && p->s->view.nfrom == 2);
    for (size_t i = 0; i < ZW_FROM_ITEMS; i++) {
        if (strcmp(p->s->from_addr[i], T1)) continue;
        char name[32];
        snprintf(name, sizeof(name), "send.from.%zu", i + 1);
        act(p, name, NULL);
    }
    type(p, "s_amt1", "0");
    CHECK("choosing the t-address; zero amount gets the invalid border",
          !strcmp(zw_send_form(p->s)->from, T1) && node_style(p, "s_amt1", GS_INPUT_INVALID));
    act(p, "send.max", "send_max_175");
    CHECK("Send all: spendable minus the fee, read-only",
          !strcmp(zw_send_form(p->s)->to[0].amount, "3.3999") && node_disabled(p, "s_amt1"));
    p->n.m.conn = ZW_CONN_REFUSED;
    act(p, "send.review", "send_not_connected_175");
    CHECK("not connected: 'Not connected yet'", !strcmp(zw_send_dialog_title(p->s), "Not connected yet"));
}

static void sv_poll_unavailable(const char *scenario, bool terminal, const char *expect)
{
    struct node n;
    struct gui_window *w = headless();
    if (!w || !node_up(&n, scenario, scenario, true)) {
        CHECK("mock up", false);
        if (w) gui_window_close(w);
        return;
    }
    struct zw_send_plan p;
    char keyed[2048];
    plan1(&p, Z0, T1, "1.5", NULL);
    zw_send_params(&p, TESTKEY, keyed, sizeof(keyed));
    struct zw_sender *s = zw_sender_start(w, &n.opt, &n.m, keyed, keyed);
    struct zw_send_status st = { .phase = ZW_SP_SUBMITTING };
    for (int i = 0; s && i < 300 && !strstr(st.text, expect); i++) {
        platform_sleep_ms(10); /* real-clock: the runner polls the mock node */
        zw_sender_poll(s, &st);
    }
    bool open = s && !zw_sender_finished(s);
    zw_sender_free(s);
    CHECK(expect, (terminal ? st.phase == ZW_SP_UNKNOWN : (open && st.phase == ZW_SP_PROGRESS)) &&
          strstr(st.text, expect) && !strstr(st.text, "private-parameter") &&
          !strcmp(st.opid, OPID) && zw_mock_calls(n.mock, "z_sendmany") == 1);
    node_down(&n);
    gui_window_close(w);
}

static void page_failed_keeps_form(void)
{
    struct page p;
    struct zw_send_out out = { .dirty = false };
    if (!page_up(&p, "send_insufficient", true, 1.0f)) { CHECK("page up", false); page_down(&p); return; }
    page_confirm_private(&p);
    bool cleared = !zw_send_form(p.s)->to[0].addr[0];
    wait_runner(&p, &out);
    char addr[ZW_ADDR_MAX] = "", amt[ZW_AMOUNT_TEXT] = "";
    gui_ui_input_text(p.ui, "s_addr1", addr, sizeof(addr));
    gui_ui_input_text(p.ui, "s_amt1", amt, sizeof(amt));
    CHECK("not sent (insufficient funds): 'Couldn't send', and the recipient and amount are back in the form",
          cleared && p.s->dlg == ZW_DLG_FAILED && !strcmp(addr, Z1) && !strcmp(amt, "1.5") && sends_of(&p) == 1);
    page_down(&p);
}

static void sv_release2_send(void)
{
    struct gui_window *w = headless();
    struct node n;
    memset(&n, 0, sizeof(n));
    snprintf(n.dir, sizeof(n.dir), TMP "/dd_release2_send");
    const char *sc = TMP "/sc_release2_send";
    mkdirs(n.dir);
    mkdirs(sc);
    zw_mock_write_cookie(n.dir, COOKIE);
    write_file(sc, "getblockchaininfo.json", "{\"chain\":\"ironwood-rel2\",\"blocks\":1299,\"headers\":1299}");
    write_file(sc, "getblockhash.json", "\"0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7\"");
    write_file(sc, "z_sendmany.json", "{\"state\":\"committed\",\"txid\":\"5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e\",\"replayed\":false}");
    n.mock = zw_mock_start(sc, n.dir, &n.port);
    if (!w || !n.mock) {
        CHECK("release2 send mock up", false);
        if (n.mock) zw_mock_stop(n.mock);
        if (w) gui_window_close(w);
        return;
    }
    snprintf(n.opt.datadir, sizeof(n.opt.datadir), "%s", n.dir);
    n.opt.rpcport = n.port;
    n.opt.profile = ZW_PROFILE_RELEASE2;
    zw_model_init(&n.m, ZW_PROFILE_RELEASE2);
    n.m.profile = ZW_PROFILE_Z23;
    n.m.port = n.port;
    struct zw_send_plan plan;
    char keyed[2048], plain[2048];
    plan1(&plan, T1, Z0, "0.999999", NULL);
    plan.fee = 100;
    zw_send_params_for(&plan, TESTKEY, true, keyed, sizeof(keyed));
    zw_send_params_for(&plan, NULL, true, plain, sizeof(plain));
    struct zw_sender *s = zw_sender_start(w, &n.opt, &n.m, keyed, plain);
    struct zw_send_status st = { .phase = ZW_SP_SUBMITTING };
    bool done = run_to_end(s, &st, 5000);
    zw_sender_free(s);
    CHECK("release2 send runner commits keyed z_sendmany on ironwood-rel2",
          done && st.phase == ZW_SP_SENT && zw_txid_ok(st.txid) &&
          zw_mock_calls(n.mock, "z_sendmany") == 1 && zw_mock_calls(n.mock, "getblockhash") >= 1);
    node_down(&n);
    gui_window_close(w);
}

static void page_release2_read_only(void)
{
    struct page p;
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("Release2 Send page fixture", false); page_down(&p); return; }
    type(&p, "s_addr1", T1);
    type(&p, "s_amt1", "1.5");
    act(&p, "send.review", NULL);
    CHECK("ordinary wallet can review the funded draft", p.s->dlg == ZW_DLG_CONFIRM);
    p.n.m.requested = ZW_PROFILE_RELEASE2;
    p.n.m.profile = ZW_PROFILE_Z23;
    snprintf(p.n.m.chain.chain, sizeof(p.n.m.chain.chain), "ironwood-rel2");
    page_frame(&p, NULL);
    CHECK("Release2 Send keeps payment controls and allows review",
          has_node(&p, "s_review") && has_node(&p, "s_addr1") && has_node(&p, "s_from"));
    bool saved = put_record(&p, p.s->store, p.s->bound, p.n.m.chain.chain, OPID);
    page_restart(&p);
    page_frame(&p, NULL);
    CHECK("Release2 keeps the existing operation visible with its details and check",
          saved && zw_send_unknown(p.s) && !strcmp(p.s->pend.opid, OPID) &&
          has_node(&p, "s_unknown_show") && has_node(&p, "s_unknown_check"));
    if (saved) CHECK("remove fixture operation record", zw_pending_erase(p.s->store));
    page_down(&p);
}

static void sv_page_states(void)
{
    struct page p;
    if (page_up(&p, "send_syncing", true, 1.0f)) page_syncing(&p);
    page_down(&p);
    if (page_up(&p, "send_success", true, 1.75f)) page_from_and_max(&p);
    page_down(&p);

}

/* The unknown-outcome state: retries, restarts, Check again's proof rules,
 * other nodes, a second window, the record on disk first, the race. */
static void sv_unknown_states(void)
{
    page_unknown_retry("send_bad_answer", true, "(a) not an operation id");
    page_unknown_retry("send_z23_unknown_state", false, "(b) unknown Z23 state");
    page_unknown_retry("send_z23_no_txid", false, "(c) committed without a txid");
    page_unknown_retry("send_z23_outcome_unknown", false, "Z23 outcome_unknown");
    page_close_mid_send();
    page_check_z23("send_z23_check_found", true);
    page_check_z23("send_z23_check_held", false);
    page_check_absent();
    page_check_history(false);
    page_check_history(true);
    page_endpoint_check(OLD_RECORD);
    page_endpoint_check(PORT_CHANGED);
    page_endpoint_check(SUFFIX_CHANGED);
    page_conflicting_evidence("send_conflicting_release", TX);
    page_conflicting_evidence("send_conflicting_txids", "");
    page_other_node();
    page_second_window();
    page_record_unwritable();
    page_finished_unwoken();
    page_bind_unwoken();
    sv_chain_of_endpoint();
    page_lock_unavailable();
}


static bool home_shield_discovery(struct page *p)
{
    struct zw_model *m = &p->n.m;
    free(m->rcv.list);
    m->rcv.list = NULL;
    if (!m->bal) { CHECK("Home balances supplied", false); return false; }
    size_t funded_rows = m->bal->n;
    m->bal->n = 0;
    unsigned rpc_before = zw_mock_request_count(p->n.mock);
    CHECK("fresh empty balances need no address query", !zw_shield_source(m->bal) &&
          zw_send_home_shield(p->s, &p->env, NULL) == ZW_SHIELD_EMPTY &&
          zw_mock_request_count(p->n.mock) == rpc_before);
    m->bal->n = funded_rows;
    struct zw_chain previous = m->chain;
    bool had_chain = m->have_chain;
    m->have_chain = true;
    snprintf(m->chain.chain, sizeof(m->chain.chain), "ironwood");
    CHECK("an old Home shield action cannot prepare a Sapling deposit on Ironwood",
          zw_send_home_shield(p->s, &p->env, NULL) == ZW_SHIELD_UNAVAILABLE &&
          zw_send_home_shield(p->s, &p->env, Z0) == ZW_SHIELD_UNAVAILABLE &&
          !p->s->shield_draft && zw_mock_request_count(p->n.mock) == rpc_before);
    m->chain = previous;
    m->have_chain = had_chain;
    CHECK("funded Home asks for a read-only address list", zw_send_home_shield(p->s, &p->env, NULL) == ZW_SHIELD_READ &&
          zw_mock_request_count(p->n.mock) == rpc_before);
    ++m->generation;
    CHECK("Home discovery after identity reset cannot create or spend",
          zw_send_home_shield(p->s, &p->env, NULL) == ZW_SHIELD_READ && !m->rcv.creating &&
          zw_mock_request_count(p->n.mock) == rpc_before);
    m->rcv.list = calloc(1, sizeof(*m->rcv.list));
    if (!m->rcv.list || !m->bal) {
        CHECK("shield balances allocated", false);
        free(m->rcv.list);
        m->rcv.list = NULL;
        return false;
    }
    return true;
}

static void home_shield_form(struct page *p)
{
    struct zw_model *m = &p->n.m;
    m->bal->n = 2;
    m->bal->rows[0] = (struct zw_bal_row){.addr = T1, .kind = ZW_ADDR_PUBLIC, .zat = 900000000};
    m->bal->rows[1] = (struct zw_bal_row){.addr = T2, .kind = ZW_ADDR_PUBLIC, .zat = 200000000,
                                           .confirmed_zat = 200000000};
    m->rcv.list->rows[0] = (struct zw_bal_row){.addr = ZC, .kind = ZW_ADDR_SPROUT};
    m->rcv.list->n = 1;
    CHECK("Sprout-only wallet requests Sapling provisioning", zw_send_home_shield(p->s, &p->env, NULL) == ZW_SHIELD_CREATE);
    m->rcv.list->rows[1] = (struct zw_bal_row){.addr = Z0, .kind = ZW_ADDR_SAPLING};
    m->rcv.list->n = 2;
    CHECK("shield selects largest confirmed and first Sapling", zw_send_home_shield(p->s, &p->env, NULL) == ZW_SHIELD_READY &&
          !strcmp(p->s->form.from,T2) && !strcmp(p->s->form.to[0].addr,Z0) && p->s->max_on);
    page_frame(p, NULL);
    char expected[40];
    zw_decimal(200000000 - ZW_DEFAULT_FEE, expected, sizeof(expected));
    CHECK("shield Max deducts ordinary fee and waits for user review", !strcmp(p->s->form.to[0].amount,expected) &&
          p->s->dlg == ZW_DLG_NONE && !p->s->pend.active && !p->s->runner);
    zw_send_cancel_review(p->s, p->ui);
    CHECK("leaving Send immediately clears shield recipient and Max", !p->s->form.to[0].addr[0] && !p->s->max_on);
    page_frame(p, NULL);
    CHECK("handover removes prior shield recipient and Max", !p->s->form.to[0].addr[0] && !p->s->max_on);
    CHECK("immediate repeated Shield is not busy", zw_send_home_shield(p->s,&p->env,Z0) == ZW_SHIELD_READY);
    zw_send_cancel_review(p->s, p->ui);
    zw_send_prefill_from(p->s, T1);
    page_frame(p, NULL);
    CHECK("explicit Home source survives the next sync", !strcmp(p->s->form.from,T1));
    m->bal->rows[1].confirmed_zat = 0;
    CHECK("with only unconfirmed public funds choose largest displayed", zw_send_home_shield(p->s,&p->env,Z1) == ZW_SHIELD_READY &&
          !strcmp(p->s->form.from,T1) && !strcmp(p->s->form.to[0].addr,Z1));
    zw_send_clear_form(p->s,p->ui);
    m->bal->rows[0].zat = m->bal->rows[1].zat = 10;
    CHECK("dust opens Send without preparing a doomed payment", zw_send_home_shield(p->s,&p->env,NULL) == ZW_SHIELD_EMPTY);
    p->s->pend.active = true;
    CHECK("shield never replaces an unresolved payment", zw_send_home_shield(p->s,&p->env,NULL) == ZW_SHIELD_BUSY && !p->s->runner);
    p->s->pend.active = false;
}

static void home_shield_draft(void)
{
    struct page p;
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("shield preview fixture", false); return; }
    if (!home_shield_discovery(&p)) { page_down(&p); return; }
    home_shield_form(&p);
    struct zw_model *m = &p.n.m;
    free(m->rcv.list);
    m->rcv.list = NULL;
    page_down(&p);
}

static void page_update_unwritable(void)
{
    struct page p;
    if (!page_up(&p, "send_conflicting_txids", false, 1.0f)) {
        CHECK("payment update mock starts", false);
        return;
    }
    char temp[sizeof(p.store) + 5];
    snprintf(temp, sizeof(temp), "%s.tmp", p.store);
    page_confirm_private(&p);
    struct zw_pending initial;
    bool saved = zw_pending_load(&initial, p.store) && initial.active && !initial.opid[0];
    CHECK("initial payment record exists before its replacement is blocked", saved);
    if (saved) {
        mkdirs(temp); /* fopen of the replacement must now fail, including as root. */
        wait_runner_end(&p);
        struct zw_send_out out = {0};
        zw_send_wake(p.s, &p.env, &out);
        page_frame(&p, NULL);
        CHECK("failed replacement retains the accepted operation ID in the visible unknown dialog",
              p.s->pending_save_failed && has_node(&p, "s_unk") && strstr(p.s->dlg_detail, OPID));
        p.n.m.port = p.n.port == 65535 ? 65534 : (uint16_t)(p.n.port + 1);
        page_frame(&p, NULL);
        CHECK("failed replacement holds the original record and operation across endpoint change",
              p.s->bound_port == p.n.port && !strcmp(p.s->pend.opid, OPID) &&
              strstr(p.s->view.other, "Copy the payment identifiers") &&
              record_is(p.store, initial.key, initial.node, "") && sends_of(&p) == 1);
        CHECK("remove the fixture's replacement blocker", rmdir(temp) == 0);
    }
    page_down(&p);
}

#if defined(_WIN32)
#define SV_HOME_VAR "LOCALAPPDATA"
#define SV_SUBSTITUTE_DIR TMP "/fallback_home/Z23/data"
#else
#define SV_HOME_VAR "HOME"
#define SV_SUBSTITUTE_DIR TMP "/fallback_home/.zclassic-c23"
#endif

static bool sv_set_home(const char *value)
{
#if defined(_WIN32)
    return _putenv_s(SV_HOME_VAR, value ? value : "") == 0;
#else
    return (value ? setenv(SV_HOME_VAR, value, 1) : unsetenv(SV_HOME_VAR)) == 0;
#endif
}

static void substitute_rpc_controls(struct node *n, struct zw_rpc *r)
{
    struct json_value value;
    struct zw_rpc_error error;
    json_init(&value);
    r->opt = &n->opt;
    unsigned before = zw_mock_request_count(n->mock);
    bool reached = zw_rpc_call(r, "getinfo", "[]", &value, &error) == ZW_OK &&
                   !strcmp(r->ep.datadir, SV_SUBSTITUTE_DIR) && zw_mock_request_count(n->mock) == before + 1;
    CHECK("ordinary read reaches the discovered fixture with the reviewed RPC port", reached);
    if (reached) {
        before = zw_mock_request_count(n->mock);
        r->send_flow = true;
        r->may_send = true;
        CHECK("confirmed-send transport refuses substitute before any POST",
              zw_rpc_call(r, "z_sendmany", "[]", &value, &error) == ZW_ERR_SEARCHING &&
              zw_mock_request_count(n->mock) == before);
        r->may_send = false;
        CHECK("check-only transport refuses substitute before any POST",
              zw_rpc_call(r, "z_getoperationstatus", "[[\"" OPID "\"]]", &value, &error) == ZW_ERR_SEARCHING &&
              zw_mock_request_count(n->mock) == before);
    }
    json_free(&value);
}

static void page_endpoint_substitution(void)
{
    struct node n;
    if (!node_up(&n, "send_success", "endpoint_substitution", false)) {
        CHECK("endpoint substitution mock starts", false);
        return;
    }
    struct zw_rpc *r = calloc(1, sizeof(*r));
    const char *previous = getenv(SV_HOME_VAR);
    char *saved = previous ? strdup(previous) : NULL;
    const char *away = TMP "/dd_endpoint_substitution_away";
    mkdirs(SV_SUBSTITUTE_DIR);
    bool prepared = r && (!previous || saved) && zw_mock_write_cookie(SV_SUBSTITUTE_DIR, COOKIE) &&
                    sv_set_home(TMP "/fallback_home");
    CHECK("fixture fallback home is available", prepared);
    if (prepared) {
        zw_mock_set_auth(n.mock, COOKIE); /* do not read the original cookie while the directory is away */
        bool moved = rename(n.dir, away) == 0;
        CHECK("explicit payment directory disappears", moved);
        if (moved) {
            substitute_rpc_controls(&n, r);
            bool restored = rename(away, n.dir) == 0;
            CHECK("original payment directory returns", restored);
            if (restored && r->send_flow) {
                struct json_value v;
                struct zw_rpc_error e;
                json_init(&v);
                unsigned before = zw_mock_calls(n.mock, "z_getoperationstatus");
                CHECK("same check client rediscovers original directory for its next authorized read",
                      zw_rpc_call(r, "z_getoperationstatus", "[[\"" OPID "\"]]", &v, &e) == ZW_OK &&
                      !strcmp(r->ep.datadir, n.dir) && zw_mock_calls(n.mock, "z_getoperationstatus") == before + 1);
                json_free(&v);
            }
        }
        CHECK("restore fixture discovery environment", sv_set_home(saved));
    }
    free(saved);
    if (r) zw_endpoint_wipe(&r->ep);
    free(r);
    node_down(&n);
}

static const char *click(struct page *p, const char *id, char *out, size_t cap)
{
    int at = gui_tree_find(p->t, id);
    struct gui_rect r = at >= 0 ? p->t->nodes[at].frame : (struct gui_rect){ 0, 0, 0, 0 };
    struct gui_event down = { .type = GUI_EV_MOUSE_BUTTON, .button = { r.x + r.w / 2, r.y + r.h / 2, 1, true, 1 } };
    struct gui_event up = down;
    struct gui_action a;
    up.button.down = false;
    gui_ui_event(p->ui, &down, &a);
    snprintf(out, cap, "%s", gui_ui_event(p->ui, &up, &a) ? a.name : "");
    return out;
}

static bool activity_frame(struct page *p)
{
    char err[96];
    zw_shell_build(p->t, &p->n.m, ZW_SCREEN_ACTIVITY);
    if (!gui_tree_end(p->t, err, sizeof(err))) return false;
    gui_ui_rebind(p->ui);
    gui_ui_layout(p->ui, 1100, 720);
    return true;
}

/* Exercise the row's actual menu item on the Activity tree, then the public
 * Send transition before rebuilding the Send page, as the shell does. */
static bool choose_activity_reply(struct page *p)
{
    struct gui_action a = {.name = "activity.tx.menu", .row = 0};
    struct zw_act_effect fx = {0};
    if (!zw_activity_action(&p->n.m, &a, &fx) || !activity_frame(p)) return false;
    char fired[GUI_ID_MAX];
    if (strcmp(click(p, "ma_reply", fired, sizeof(fired)), "tx.reply")) return false;
    snprintf(a.name, sizeof(a.name), "%s", fired);
    if (!zw_activity_action(&p->n.m, &a, &fx) || !fx.open_send) return false;
    zw_send_sync(p->s, &p->env);
    bool opened = zw_send_activity_reply(p->s, &p->env);
    page_frame(p, NULL);
    return opened;
}

static void check_reply_editor(struct page *p)
{
    char memo[ZW_MEMO_EDIT_MAX + 1];
    CHECK("Activity reply opens a single recipient and its editable memo",
          p->s->shown == 1 && p->s->dlg == ZW_DLG_MEMO && has_node(p, "s_memo_edit"));
    CHECK("the reply uses the memo's address and the beta13 amount", !strcmp(p->s->form.to[0].addr, Z1) &&
          !strcmp(p->s->form.to[0].amount, "0.0001"));
    CHECK("the editor includes the current wallet reply address",
          gui_ui_input_text(p->ui, "s_memo_edit", memo, sizeof(memo)) && !strcmp(memo, "\nReply to:\n" Z0));
    struct gui_input_state *editor = gui_ui_input_find(p->ui, "s_memo_edit", false, 0);
    CHECK("typing starts before the return address", editor && !editor->caret && !editor->anchor);
    type(p, "s_memo_edit", "Edited reply");
    act(p, "send.memo.ok", NULL);
    CHECK("accepting an edited memo returns to the unsent draft", p->s->dlg == ZW_DLG_NONE &&
          !strcmp(p->s->form.to[0].memo, "Edited reply") && !p->s->pend.active && sends_of(p) == 0);
}

static void check_reply_discard(struct page *p)
{
    act(p, "send.add", NULL);
    type(p, "s_addr2", T1);
    type(p, "s_amt2", "2.5");
    CHECK("replying with existing recipients asks before discarding", choose_activity_reply(p) && has_node(p, "sx_no"));
    char fired[GUI_ID_MAX];
    act(p, click(p, "sx_no", fired, sizeof(fired)), NULL);
    CHECK("No keeps both recipients, amount and memo", p->s->shown == 2 && !strcmp(p->s->form.to[1].addr, T1) &&
          !strcmp(p->s->form.to[1].amount, "2.5") && !strcmp(p->s->form.to[0].memo, "Edited reply"));
    CHECK("choosing Reply again prompts again", choose_activity_reply(p) && has_node(p, "sx_yes"));
    act(p, click(p, "sx_yes", fired, sizeof(fired)), NULL);
    check_reply_editor(p);
}

static void check_reply_unresolved(struct page *p, bool finished)
{
    p->s->pend = (struct zw_pending){.active = true, .finished = finished, .key = TESTKEY, .opid = OPID};
    CHECK("fixture represents the requested submitted or unknown payment", finished ? zw_send_unknown(p->s) : zw_send_busy(p->s));
    CHECK("Activity Reply refuses while the payment is unresolved", !choose_activity_reply(p));
    CHECK("refusal preserves the payment identity and current draft without another RPC",
          !strcmp(p->s->pend.key, TESTKEY) && !strcmp(p->s->pend.opid, OPID) &&
          !strcmp(p->s->form.to[0].memo, "Edited reply") && sends_of(p) == 0);
}

static void page_activity_reply(void)
{
    struct page p;
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("reply fixture opens", false); page_down(&p); return; }
    zw_activity_free(p.n.m.act);
    p.n.m.act = calloc(1, sizeof(*p.n.m.act));
    struct zw_tx received = {.txid = TX, .addr = Z0, .kind = ZW_TX_RECEIVED};
    if (!p.n.m.act || !zw_activity_push(p.n.m.act, &received, "Message\n" Z1)) {
        CHECK("reply row fixture allocated", false);
        page_down(&p);
        return;
    }
    zw_activity_sources(p.ui, &p.n.m);
    CHECK("the Activity menu opens Send for the clicked memo", choose_activity_reply(&p));
    check_reply_editor(&p);
    check_reply_discard(&p);
    check_reply_unresolved(&p, false);
    check_reply_unresolved(&p, true);
    page_down(&p);
}

static void sv_persistence_boundaries(void)
{
    page_update_unwritable();
    page_endpoint_substitution();
}

static struct zw_send_out uri_enter(struct page *p, const char *link)
{
    struct zw_send_out out;
    zw_send_open_uri(p->s, &p->env);
    page_frame(p, NULL);
    struct gui_action a;
    struct gui_event paste = {.type=GUI_EV_KEY, .mods=GUI_MOD_CTRL, .key={GUI_KEY_V,0,true,false}};
    gui_clipboard_set_text(p->win,link,strlen(link));
    gui_ui_event(p->ui,&paste,&a);
    zw_send_action(p->s, &p->env, "send.uri.apply", &out);
    return out;
}

static void payment_uri_boundaries(struct page *p)
{
    struct zw_send_out out;
    zw_send_clear_form(p->s,p->ui);
    const char prefix[] = "zclassic:" ZC "?memo=";
    char uri[sizeof(prefix) + 2*ZW_MEMO_MAX];
    memcpy(uri,prefix,sizeof(prefix)-1);
    for (size_t i=0; i<ZW_MEMO_MAX; i++) memcpy(uri+sizeof(prefix)-1+2*i,"41",2);
    uri[sizeof(uri)-1]=0;
    uri_enter(p,uri);
    CHECK("a full 512-byte hex memo pastes intact into a no-amount Sprout draft",
          p->s->dlg==ZW_DLG_NONE && !strcmp(p->s->form.to[0].addr,ZC) &&
          !p->s->form.to[0].amount[0] && strlen(p->s->form.to[0].memo)==ZW_MEMO_MAX);
    out=uri_enter(p,"zclassic:" T1 "?memo=Hello");
    CHECK("the public memo is left out and the user is told",
          p->s->dlg==ZW_DLG_DISCARD && !p->s->uri_draft.memo[0] && out.msg_set && strstr(out.msg,"omitted"));
    p->n.m.conn=ZW_CONN_REFUSED;
    zw_send_action(p->s,&p->env,"send.discard.yes",&out);
    CHECK("losing the wallet before accepting replacement keeps the old draft",
          !strcmp(p->s->form.to[0].addr,ZC) && p->s->dlg==ZW_DLG_NONE && !zw_send_uri_ready(&p->n.m));
    p->n.m.conn=ZW_CONN_ONLINE;
    p->n.m.wallet_cached=true;
    CHECK("a chain-only reconnect cannot open a payment link",
          !zw_send_open_uri(p->s,&p->env));
    p->n.m.wallet_cached=false;
    uri_enter(p,"zclassic:" T1);
    zw_send_cancel_review(p->s, p->ui);
    zw_send_action(p->s,&p->env,"send.discard.yes",&out);
    CHECK("a handover invalidates a queued URI replacement",
          !p->s->uri_draft.addr[0] && !strcmp(p->s->form.to[0].addr,ZC));
}

static void payment_uri_review_memo(struct page *p)
{
    static const char hex[] = "3f205c78633320c3a9f09f9982";
    struct zw_send_out out;
    zw_send_clear_form(p->s, p->ui);
    uri_enter(p, "zclassic:" Z0 "?amt=0.125&memo=3f205c78633320c3a9f09f9982");
    page_frame(p, NULL);
    const struct zw_rcpt *recipient = &p->s->pending.to[0];
    char wire[2 * ZW_MEMO_MAX + 1];
    CHECK("confirmation distinguishes literal question mark and escape from accented and emoji bytes",
          p->s->dlg == ZW_DLG_CONFIRM && gui_tree_find(p->t, "sc_memo_key1") >= 0 &&
          !strcmp(node_label(p, "sc_memo1"), "? \\\\xc3 \\xc3\\xa9\\xf0\\x9f\\x99\\x82"));
    CHECK("review leaves the exact outgoing memo bytes intact",
          zw_memo_hex(recipient, wire, sizeof(wire)) && !strcmp(wire, hex));
    zw_send_action(p->s, &p->env, "send.close", &out);
}

static bool review_node_fits(const struct page *p, const char *id)
{
    int at = gui_tree_find(p->t, id);
    if (at < 0) return false;
    struct gui_rect r = p->t->nodes[at].frame;
    return r.w > 0 && r.h > 0 && r.y >= 0 && r.y + r.h <= p->ui->h && r.x >= 0 && r.x + r.w <= p->ui->w;
}

static void fill_long_memo(struct page *p, size_t row, size_t length)
{
    static const char *const addresses[] = { Z0, Z1, Z0 };
    char id[32], memo[ZW_MEMO_MAX + 1];
    for (size_t i = 0; i < length - 4; i += 2) memcpy(memo + i, "\xc3\xa9", 2);
    snprintf(memo + length - 4, 5, "\tEND");
    if (row) act(p, "send.add", NULL);
    snprintf(id, sizeof(id), "s_addr%zu", row + 1);
    type(p, id, addresses[row]);
    snprintf(id, sizeof(id), "s_amt%zu", row + 1);
    type(p, id, "0.01");
    snprintf(id, sizeof(id), "send.memo.%zu", row + 1);
    act(p, id, NULL);
    type(p, "s_memo_edit", memo);
    act(p, "send.memo.ok", NULL);
}

static bool read_memo_end(struct page *p, size_t row, int width, int height)
{
    char action[32], id[32];
    snprintf(action, sizeof(action), "send.review.next.%zu", row + 1);
    struct zw_send_out out;
    for (size_t i = ZW_REVIEW_MEMO_BYTES; i < ZW_MEMO_MAX; i += ZW_REVIEW_MEMO_BYTES)
        zw_send_action(p->s, &p->env, action, &out);
    page_frame(p, NULL);
    gui_ui_layout(p->ui, width, height);
    snprintf(id, sizeof(id), "sc_memo%zu", row + 1);
    const char *shown = node_label(p, id);
    return strstr(shown, "\\x09END") && review_node_fits(p, id) && review_node_fits(p, "sc_fee_v") &&
           review_node_fits(p, "sc_cancel") && review_node_fits(p, row == 2 ? "sc_send" : "sc_next");
}

static void review_long_memos(struct page *p)
{
    zw_send_clear_form(p->s, p->ui);
    for (size_t i = 0; i < 3; i++) fill_long_memo(p, i, ZW_MEMO_MAX);
    act(p, "send.review", NULL);
    bool fit = true;
    for (size_t i = 0; i < 3; i++) {
        fit &= read_memo_end(p, i, 1100, 720);
        fit &= read_memo_end(p, i, 800, 600);
        act(p, "send.review.next", NULL);
    }
    CHECK("three full memos expose each final byte, fee and review actions at normal and compact size", fit);
    CHECK("stale Next recipient on the final page cannot submit", p->s->dlg == ZW_DLG_CONFIRM && !p->s->runner);
    act(p, "send.review.previous", NULL);
    CHECK("prior recipient retains the reviewed memo byte range",
          !strcmp(node_label(p, "sc_memo_range2"), "Memo bytes 481-512 of 512"));
    act(p, "send.close", NULL);
    zw_send_clear_form(p->s, p->ui);
    for (size_t i = 0; i < 3; i++) fill_long_memo(p, i, ZW_REVIEW_MEMO_BYTES);
    act(p, "send.review", NULL);
    fit = true;
    for (size_t i = 0; i < 3; i++) {
        fit &= read_memo_end(p, i, 800, 600);
        act(p, "send.review.next", NULL);
    }
    CHECK("three escaped memos exactly one page long keep every recipient and footer reachable", fit);
    act(p, "send.close", NULL);
}

static void payment_uri_replace_without_extras(struct page *p)
{
    struct zw_send_out out;
    zw_send_clear_form(p->s, p->ui);
    uri_enter(p, "zclassic:" Z0 "?amount=0.125&memo=4869");
    CHECK("first link enters review with amount and memo", p->s->dlg == ZW_DLG_CONFIRM &&
          !strcmp(p->s->form.to[0].amount, "0.125") && !strcmp(p->s->form.to[0].memo, "Hi"));
    zw_send_action(p->s, &p->env, "send.close", &out);
    uri_enter(p, "zclassic:" T1);
    CHECK("bare-address replacement waits for discard approval", p->s->dlg == ZW_DLG_DISCARD &&
          !strcmp(p->s->form.to[0].addr, Z0));
    zw_send_action(p->s, &p->env, "send.discard.yes", &out);
    page_frame(p, NULL);
    CHECK("replacement without amount or memo clears both fields and stays editable",
          p->s->dlg == ZW_DLG_NONE && !strcmp(p->s->form.to[0].addr, T1) &&
          !p->s->form.to[0].amount[0] && !p->s->form.to[0].memo[0]);
}
static void page_payment_uri(void)
{
    struct page p;
    if (!page_up(&p, "send_success", true, 1.0f)) {
        CHECK("payment URI fixture starts", false); page_down(&p); return;
    }
    struct zw_send_out out;
    uri_enter(&p, "zclassic:" Z0 "?AMT=0.00000001&MsG=4869");
    CHECK("one zatoshi and the decoded hex memo open as an editable recipient",
          p.s->dlg == ZW_DLG_CONFIRM && !strcmp(p.s->form.to[0].addr,Z0) &&
          !strcmp(p.s->form.to[0].amount,"0.00000001") && !strcmp(p.s->form.to[0].memo,"Hi"));
    zw_send_action(p.s, &p.env, "send.close", &out);
    uri_enter(&p, "zclassic:" T1 "?amount=2&unknown=1");
    CHECK("unsupported parameter leaves the original draft intact", p.s->dlg == ZW_DLG_URI &&
          !strcmp(p.s->form.to[0].addr,Z0) && !strcmp(p.s->form.to[0].memo,"Hi"));
    zw_send_action(p.s, &p.env, "send.close.uri", &out);
    uri_enter(&p, "zclassic:" T1 "?amount=2");
    CHECK("another link requires explicit discard", p.s->dlg == ZW_DLG_DISCARD && !strcmp(p.s->form.to[0].addr,Z0));
    zw_send_action(p.s, &p.env, "send.close", &out);
    CHECK("cancel keeps the old recipient and memo", !strcmp(p.s->form.to[0].addr,Z0) && !strcmp(p.s->form.to[0].memo,"Hi"));
    uri_enter(&p, "zclassic:" T1 "?amount=2");
    zw_send_action(p.s, &p.env, "send.discard.yes", &out);
    CHECK("explicit discard opens ordinary Review for the replacement", p.s->dlg == ZW_DLG_CONFIRM &&
          !strcmp(p.s->form.to[0].addr,T1) && !strcmp(p.s->form.to[0].amount,"2") && !p.s->form.to[0].memo[0]);
    zw_send_action(p.s, &p.env, "send.close", &out);
    p.s->pend.active = true;
    CHECK("a pending payment prevents opening a link", !zw_send_open_uri(p.s,&p.env));
    p.s->pend.active = false;
    payment_uri_boundaries(&p);
    payment_uri_replace_without_extras(&p);
    payment_uri_review_memo(&p);
    review_long_memos(&p);
    CHECK("opening links and replacing drafts never submits", zw_mock_calls(p.n.mock,"z_sendmany") == 0 &&
          zw_mock_calls(p.n.mock,"core.wallet.transaction.send") == 0);
    page_down(&p);
}

static void page_review_custom_fee(struct page *p)
{
    type(p, "s_addr1", Z1);
    type(p, "s_amt1", "1.5");
    type(p, "s_fee", "0.000000001");
    act(p, "send.review", NULL);
    CHECK("overprecision blocks review and submission", p->s->dlg == ZW_DLG_ERROR &&
          strstr(p->s->dlg_body, "valid network fee") && !sends_of(p));
    act(p, "send.close", NULL);
    type(p, "s_fee", "0");
    CHECK("explicit zero fee is accepted in the draft", p->s->form.fee == 0);
    type(p, "s_fee", "0.00025");
    CHECK("draft total includes the custom fee", strstr(p->s->view.totals, "1.50025"));
    act(p, "send.max", NULL);
    CHECK("Max spends the balance less the edited fee", !strcmp(p->s->form.to[0].amount, "12.49975"));
    type(p, "s_fee", "0.0003");
    CHECK("editing a fee updates an active Max amount", !strcmp(p->s->form.to[0].amount, "12.4997"));
    act(p, "send.review", NULL);
    CHECK("review binds the custom fee and explains its privacy impact", p->s->dlg == ZW_DLG_CONFIRM &&
          p->s->pending.fee == 30000 && has_node(p, "sc_fee_privacy") && !sends_of(p));
    act(p, "send.close", NULL);
}

static void page_custom_fees(void)
{
    struct page p;
    if (!page_up(&p, "send_success", true, 1.0f)) { CHECK("fee fixture opens", false); page_down(&p); return; }
    CHECK("fee editor defaults to read-only", !p.s->form.explicit_fee && node_disabled(&p, "s_fee"));
    CHECK("owner preference is saved", zw_send_set_custom_fees(p.s, true));
    page_restart(&p);
    page_frame(&p, NULL);
    CHECK("restart restores the owner's editable fee preference", p.s->form.explicit_fee && !node_disabled(&p, "s_fee"));
    page_review_custom_fee(&p);
    CHECK("opt-out is persisted", zw_send_set_custom_fees(p.s, false));
    page_frame(&p, NULL);
    CHECK("opt-out restores read-only default fee", node_disabled(&p, "s_fee") && p.s->form.fee == ZW_DEFAULT_FEE);
    page_restart(&p);
    CHECK("restart preserves opt-out", !p.s->form.explicit_fee);
    page_down(&p);
}

static void sv_ux23_spendable_and_fee(void)
{
    struct zw_model m = { .have_wallet = true, .wallet = { .known = true, .spendable = 0, .pending_blocks = 2 } };
    struct zw_bal_row zr = { .kind = ZW_ADDR_SAPLING, .zat = 599999900, .confirmed_zat = 599999900 };
    struct zw_bal_row tr = { .kind = ZW_ADDR_PUBLIC, .zat = 599999900, .confirmed_zat = 599999900 };
    CHECK("Z23 shielded row spendable is capped by walletsummary.spendable while public rows stay unchanged",
          zw_row_spendable(&m, &zr) == 0 && zw_row_spendable(&m, &tr) == 599999900);
    struct zw_send_plan p;
    plan1(&p, Z0, T1, "5.999999", NULL);
    p.fee = 100;
    struct zw_funds f = { .known = true, .displayed = 599999900, .confirmed = 599999900 };
    char err[400];
    bool exact_hint = !zw_send_validate(&p, &f, false, true, NULL, err, sizeof(err)) &&
                      strstr(err, "Click Send all to subtract the fee.") != NULL;
    CHECK("entering exact full balance hints to click Send all to subtract the fee", exact_hint);
}

static void sv_ironwood_account_and_details(void)
{
    static const char IW_Z1[] = "ziron1atsuvqeuagmcdj89sflj82pgtqp3pl5n0fl2mxjz7cqrkx0ahlamk7x2709szvj6ggsncm7dn73";
    static const char IW_Z2[] = "ziron1e6mwuqzwl5prrt3tl60waghh5clauaqcah24qnkll0vaptmhccpm4z66x7ugav2kpxj65wwsqy2";
    static const char IW_T1[] = "N3tyv2tgdejfC5K5NNYPhfYofVY7p4mAW8eD9P";
    struct zw_model m = { .have_chain = true, .have_wallet = true, .wallet.known = true, .wallet.spendable = 99999900 };
    snprintf(m.chain.chain, sizeof(m.chain.chain), "ironwood-rel2");
    CHECK("ironwood-rel2 defaults fee to 100 zat before getwalletinfo arrives", zw_send_default_fee(&m) == 100);
    struct zw_balances bal = { .n = 2 };
    snprintf(bal.rows[0].addr, sizeof(bal.rows[0].addr), "%s", IW_Z1);
    bal.rows[0].zat = bal.rows[0].confirmed_zat = 50000000;
    bal.rows[0].kind = ZW_ADDR_SAPLING;
    snprintf(bal.rows[1].addr, sizeof(bal.rows[1].addr), "%s", IW_Z2);
    bal.rows[1].zat = bal.rows[1].confirmed_zat = 49999900;
    bal.rows[1].kind = ZW_ADDR_SAPLING;
    m.bal = &bal;
    int64_t tot = 0, conf = 0;
    CHECK("zw_ironwood_private_funds sums fragmented ziron1 balances",
          zw_ironwood_private_funds(&m, &tot, &conf) && tot == 99999900 && conf == 99999900);
    struct zw_send_plan p;
    plan1(&p, "account", IW_Z1, "0.8", NULL);
    p.fee = 100;
    struct zw_funds f = { .known = true, .displayed = tot, .confirmed = conf };
    char err[400], out[512];
    CHECK("account->ziron1 is private, validates on ironwood-rel2, rejected on main",
          zw_send_category(&p) == ZW_CAT_PRIVATE &&
          zw_send_validate(&p, &f, false, true, "ironwood-rel2", err, sizeof(err)) &&
          !zw_send_validate(&p, &f, false, false, "main", err, sizeof(err)) &&
          zw_send_params_for(&p, "zq-IW", true, out, sizeof(out)) &&
          strstr(out, "[\"account\",[{\"address\":\"ziron1") != NULL);
    plan1(&p, "account", IW_T1, "0.8", NULL);
    p.fee = 100;
    CHECK("account->N3ty is deshield and validates on ironwood-rel2",
          zw_send_category(&p) == ZW_CAT_DESHIELD &&
          zw_send_validate(&p, &f, false, true, "ironwood-rel2", err, sizeof(err)));
    struct zw_send *s = zw_send_new();
    struct gui_tree *tree = gui_tree_new();
    struct gui_ui *ui = gui_ui_new(tree);
    snprintf(s->st.text, sizeof(s->st.text), "Unexpected node rejection 42");
    snprintf(s->st.raw, sizeof(s->st.raw), "Unexpected node rejection 42");
    zw_send_show_failure(s, ui);
    bool auto_open = s->details_open && strstr(s->dlg_detail, "Unexpected node rejection 42") != NULL;
    snprintf(s->st.text, sizeof(s->st.text), "wallet is locked");
    snprintf(s->st.raw, sizeof(s->st.raw), "wallet is locked");
    zw_send_show_failure(s, ui);
    bool stays_closed = !s->details_open;
    CHECK("Couldn't send auto-opens details on generic fallback and keeps matched humane errors concise",
          auto_open && stays_closed);
    CHECK("ironwood anchor/frontier errors map to catching-up humane message",
          strstr(zw_flow_humane("Ironwood note commitment anchor unavailable"), "catching up") != NULL &&
          strstr(zw_flow_humane("Ironwood note witness out of sync with chain tip"), "catching up") != NULL);
    zw_send_free(s);
    gui_ui_free(ui);
    gui_tree_free(tree);
}

int test_z23wallet_send(void)
{
    printf("\n=== z23wallet_send ===\n");
    g_fail = 0;
    mkdirs(TMP);
    sv_addresses();
    sv_address_rules();
    sv_amounts();
    sv_categories();
    sv_validation();
    sv_params();
    sv_flow();
    sv_flow_unknown();
    sv_flow_humane();
    sv_ux23_spendable_and_fee();
    sv_ironwood_account_and_details();
    sv_flow_check();
    sv_store();
    sv_allowlist();
    struct zw_sender_timing fast = { 10, 20, 3000, 3000 };
    zw_sender_set_timing(&fast);
    sv_runner_cases();
    sv_runner_in_progress(&fast);
    sv_runner_executing();
    page_beta15_lock();
    sv_page_flow();
    page_recipient_network();
    page_custom_fees();
    page_activity_reply();
    page_review_handover();
    page_release2_read_only();
    sv_release2_send();
    page_payment_uri();
    sv_page_states();
    home_shield_draft();
    sv_poll_unavailable("send_poll_lost", false, "connection to the node was lost");
    sv_poll_unavailable("send_status_missing", true, "z_getoperationstatus");
    sv_poll_unavailable("send_journal_missing", true, "z_listsendjournal");
    page_quit_follows();
    page_failed_keeps_form();
    sv_unknown_states();
    sv_persistence_boundaries();
    return g_fail;
}
