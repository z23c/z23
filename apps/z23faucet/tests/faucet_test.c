/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zf.h"

#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

static const char zf_test_tm[] = "tm111111111111111111111111111111111";
static const char zf_test_t2[] = "t2111111111111111111111111111111111";
static const char zf_test_sapling[] =
    "ztestsapling1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
static const char zf_test_txid[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static unsigned zf_checks, zf_failures;

static void zf_test_check(bool condition, const char *expression, int line)
{
    ++zf_checks;
    if (!condition) {
        ++zf_failures;
        fprintf(stderr, "FAIL line %d: %s\n", line, expression);
    }
}

#define ZF_CHECK(expression) zf_test_check((expression), #expression, __LINE__)

static void zf_test_addresses(void)
{
    ZF_CHECK(zf_addr_classify(zf_test_tm) == ZF_ADDR_TRANSPARENT);
    ZF_CHECK(zf_addr_classify(zf_test_t2) == ZF_ADDR_TRANSPARENT);
    ZF_CHECK(zf_addr_classify(zf_test_sapling) == ZF_ADDR_SAPLING);
    const char *bad[] = {
        NULL, "", "tm1", "t111111111111111111111111111111111", "t311111111111111111111111111111111",
        "zs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        "tm1111111111111111\"111111111111111", "tm1111111111111111\\111111111111111",
        "tm11111111111111111111111111111111\n", " tm111111111111111111111111111111111",
        "tm111111111111111111111111111111110", "tm1111111111111111111111111111111111111111",
        "ztestsapling1q"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        ZF_CHECK(zf_addr_classify(bad[i]) == ZF_ADDR_INVALID);
    char address[ZF_ADDRESS_CAP];
    strcpy(address, zf_test_sapling);
    address[20] = 'Q';
    ZF_CHECK(zf_addr_classify(address) == ZF_ADDR_INVALID);
    address[20] = '1';
    ZF_CHECK(zf_addr_classify(address) == ZF_ADDR_INVALID);
}

static void zf_test_chain(void)
{
    ZF_CHECK(zf_chain_is_safe_testnet("test"));
    ZF_CHECK(zf_chain_is_safe_testnet("regtest"));
    const char *bad[] = { NULL, "", "main", "mainnet", "testnet", "TEST", "test\n", " test" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) ZF_CHECK(!zf_chain_is_safe_testnet(bad[i]));
}

static void zf_test_encoding(void)
{
    char text[80];
    ZF_CHECK(zf_base64_encode("", 0, text, 1) && !*text);
    ZF_CHECK(zf_base64_encode("f", 1, text, sizeof(text)) && !strcmp(text, "Zg=="));
    ZF_CHECK(zf_base64_encode("fo", 2, text, sizeof(text)) && !strcmp(text, "Zm8="));
    ZF_CHECK(zf_base64_encode("foo", 3, text, sizeof(text)) && !strcmp(text, "Zm9v"));
    ZF_CHECK(zf_base64_encode("user:pass", 9, text, sizeof(text)) && !strcmp(text, "dXNlcjpwYXNz"));
    const unsigned char raw[] = { 255, 0, 128 };
    ZF_CHECK(zf_base64_encode(raw, sizeof(raw), text, sizeof(text)) && !strcmp(text, "/wCA"));
    ZF_CHECK(!zf_base64_encode("foo", 3, text, 4));
    ZF_CHECK(zf_json_escape("a\"\\\n\001", text, sizeof(text)) && !strcmp(text, "a\\\"\\\\\\u000a\\u0001"));
    ZF_CHECK(!zf_json_escape("\n", text, 6));
    ZF_CHECK(zf_json_escape("\n", text, 7));
}

static void zf_test_json(void)
{
    const char *json = "{\"outer\":{\"chain\":\"main\"},\"cha\\u0069n\":\"te\\u0073t\","
                       "\"blocks\":1.25e2,\"ready\":true,\"done\":false,\"symbol\":\"\\ud83d\\ude80\"}";
    char text[32];
    double height;
    bool ready;
    ZF_CHECK(zf_json_find_string(json, "chain", text, sizeof(text)) && !strcmp(text, "test"));
    ZF_CHECK(zf_json_find_string(json, "symbol", text, sizeof(text)) && !strcmp(text, "\xf0\x9f\x9a\x80"));
    ZF_CHECK(!zf_json_find_string(json, "chain", text, 4));
    ZF_CHECK(zf_json_find_number(json, "blocks", &height) && height == 125);
    ZF_CHECK(zf_json_find_bool(json, "ready", &ready) && ready);
    ZF_CHECK(zf_json_find_bool(json, "done", &ready) && !ready);
    ZF_CHECK(!zf_json_find_bool("{\"x\":truefalse}", "x", &ready));
    ZF_CHECK(!zf_json_find_number("{\"x\":01}", "x", &height));
    ZF_CHECK(!zf_json_find_number("{\"x\":1e999}", "x", &height));
    ZF_CHECK(!zf_json_find_string("{\"x\":\"a\\u0000b\"}", "x", text, sizeof(text)));
    ZF_CHECK(!zf_json_find_string("{\"x\":\"a\",\"\\u0078\":\"b\"}", "x", text, sizeof(text)));
    ZF_CHECK(!zf_json_find_string("{\"x\":\"a\"}junk", "x", text, sizeof(text)));
    ZF_CHECK(!zf_json_find_string("{\"x\":\"\\uDC00\"}", "x", text, sizeof(text)));
    ZF_CHECK(!zf_json_find_string("{\"x\":\"\xc0\x80\"}", "x", text, sizeof(text)));
}

static void zf_test_amounts(void)
{
    int64_t amount;
    char text[32];
    ZF_CHECK(zf_parse_amount("500.01234567", &amount) && amount == INT64_C(50001234567));
    zf_format_amount(amount, text);
    ZF_CHECK(!strcmp(text, "500.01234567"));
    ZF_CHECK(zf_parse_amount("1e-8", &amount) && amount == 1);
    ZF_CHECK(!zf_parse_amount("1e-9", &amount));
    ZF_CHECK(!zf_parse_amount("-1", &amount));
    ZF_CHECK(!zf_parse_amount("999999999999999999999999", &amount));
}

static void zf_test_rate_limits(void)
{
    static struct zf_rate rate;
    const int64_t t = 1720000000, drip = ZF_DEFAULT_DRIP;
    ZF_CHECK(zf_rate_init(&rate, NULL, 2 * drip, 600, 120, t));
    ZF_CHECK(!zf_rate_check(&rate, zf_test_tm, "127.0.0.1", drip, t));
    ZF_CHECK(zf_rate_record(&rate, zf_test_tm, "127.0.0.1", drip, zf_test_txid, t));
    ZF_CHECK(zf_rate_check(&rate, zf_test_tm, "127.0.0.2", drip, t + 1) == 599);
    ZF_CHECK(zf_rate_check(&rate, zf_test_t2, "127.0.0.1", drip, t + 5) == 115);
    ZF_CHECK(zf_rate_record(&rate, zf_test_t2, "127.0.0.2", drip, zf_test_txid, t + 120));
    ZF_CHECK(zf_rate_check(&rate, zf_test_sapling, "::1", drip, t + 500) == ZF_SECS_PER_DAY - 500);
    ZF_CHECK(!zf_rate_check(&rate, zf_test_sapling, "::1", drip, t + ZF_SECS_PER_DAY));
    ZF_CHECK(zf_rate_check(&rate, zf_test_sapling, "::1", 2 * drip, t + ZF_SECS_PER_DAY) == 120);
}

static void zf_test_rate_ring(void)
{
    static struct zf_rate rate;
    const int64_t t = 1720000000;
    ZF_CHECK(zf_rate_init(&rate, NULL, ZF_DEFAULT_BUDGET, 1, 1, t));
    for (int i = 0; i < ZF_RECENT_DRIPS + 4; ++i)
        ZF_CHECK(zf_rate_record(&rate, zf_test_tm, "127.0.0.1", 1, zf_test_txid, t + i));
    ZF_CHECK(rate.recent_count == ZF_RECENT_DRIPS && rate.recent_next == 4);
    ZF_CHECK(rate.recent[rate.recent_next].at == t + 4);
    ZF_CHECK(rate.recent[3].at == t + ZF_RECENT_DRIPS + 3);
}

static void zf_test_rate_tables(void)
{
    static struct zf_rate rate;
    ZF_CHECK(zf_rate_init(&rate, NULL, ZF_DEFAULT_BUDGET, 600, 120, 1000));
    char address[ZF_ADDRESS_CAP], ip[ZF_IP_CAP];
    for (size_t i = 0; i < ZF_RATE_KEYS; ++i) {
        strcpy(address, zf_test_tm);
        address[2] = (char)('a' + i / 16);
        address[3] = (char)('a' + i % 16);
        if (address[2] >= 'l') ++address[2];
        if (address[3] >= 'l') ++address[3];
        snprintf(ip, sizeof(ip), "127.0.%zu.1", i);
        ZF_CHECK(zf_rate_record(&rate, address, ip, 1, zf_test_txid, 1000));
    }
    ZF_CHECK(zf_rate_check(&rate, zf_test_tm, "::1", 1, 1000) == 600);
    ZF_CHECK(!zf_rate_check(&rate, zf_test_tm, "::1", 1, 1600));
}

static bool zf_test_temp_dir(char dir[ZF_PATH_CAP])
{
#ifdef _WIN32
    char temp[MAX_PATH];
    DWORD len = GetTempPathA(MAX_PATH, temp);
    if (!len || len >= MAX_PATH) return false;
    for (unsigned i = 0; i < 32; ++i) {
        int n = snprintf(dir, ZF_PATH_CAP, "%sz23-faucet-%lu-%" PRId64 "-%u", temp,
                         GetCurrentProcessId(), zf_monotonic_ms(), i);
        if (n <= 0 || n >= ZF_PATH_CAP) return false;
        if (CreateDirectoryA(dir, NULL)) return true;
        if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    }
    return false;
#else
    const char *temp = getenv("TMPDIR");
    int n = snprintf(dir, ZF_PATH_CAP, "%s/z23-faucet-XXXXXX", temp ? temp : "/tmp");
    return n > 0 && n < ZF_PATH_CAP && mkdtemp(dir) != NULL;
#endif
}

static bool zf_test_remove_dir(const char *dir)
{
#ifdef _WIN32
    return RemoveDirectoryA(dir) != 0;
#else
    return rmdir(dir) == 0;
#endif
}

static bool zf_test_write_file(const char *dir, const char *name, const char *content)
{
    char path[ZF_PATH_CAP];
    if (!zf_state_path(path, dir, name)) return false;
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fputs(content, file) != EOF;
    return fclose(file) == 0 && ok;
}

static bool zf_test_file_equals(const char *dir, const char *name, const char *expected)
{
    char path[ZF_PATH_CAP], bytes[128];
    if (!zf_state_path(path, dir, name)) return false;
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t n = fread(bytes, 1, sizeof(bytes), file);
    bool ok = !ferror(file) && n == strlen(expected) && !memcmp(bytes, expected, n);
    return fclose(file) == 0 && ok;
}

static void zf_test_unlink(const char *dir, const char *name)
{
    char path[ZF_PATH_CAP];
    ZF_CHECK(zf_state_path(path, dir, name) && !remove(path));
}

static void zf_test_expiry(const char *dir)
{
    struct zf_expiry first, reload, blocked;
    const int64_t now = 1700000000, deadline = now + 30 * ZF_SECS_PER_DAY;
    char countdown[32], marker[96], state[96];
    ZF_CHECK(zf_expiry_init(&first, dir, 35, now));
    ZF_CHECK(first.launch_unix == now && first.expires_unix == deadline && !first.destroyed);
    snprintf(state, sizeof(state), "launch=%" PRId64 "\nexpires=%" PRId64 "\n", now, deadline);
    ZF_CHECK(zf_test_file_equals(dir, "faucet_expiry.state", state));
    ZF_CHECK(zf_expiry_init(&reload, dir, 1, now + ZF_SECS_PER_DAY));
    ZF_CHECK(reload.launch_unix == now && reload.expires_unix == deadline);
    ZF_CHECK(!zf_expiry_expired(&reload, deadline - 1));
    ZF_CHECK(zf_expiry_expired(&reload, deadline));
    zf_expiry_format_countdown(zf_expiry_remaining(&reload, now + 48), countdown, sizeof(countdown));
    ZF_CHECK(!strcmp(countdown, "29d 23h 59m 12s"));
    zf_expiry_format_countdown(zf_expiry_remaining(&reload, deadline + 1), countdown, sizeof(countdown));
    ZF_CHECK(!strcmp(countdown, "EXPIRED"));
    unsigned char secret[64], empty[sizeof(secret)] = {0};
    memset(secret, 0xd5, sizeof(secret));
    ZF_CHECK(zf_expiry_self_destruct(&reload, deadline + 1, secret, sizeof(secret)));
    ZF_CHECK(!memcmp(secret, empty, sizeof(secret)) && reload.destroyed);
    snprintf(marker, sizeof(marker), "destroyed_unix=%" PRId64 "\nreason=ttl_expired\n", deadline + 1);
    ZF_CHECK(zf_test_file_equals(dir, "faucet_destroyed.flag", marker));
    ZF_CHECK(!zf_expiry_init(&blocked, dir, 30, deadline + 2) && blocked.destroyed);
    ZF_CHECK(zf_expiry_remaining(&blocked, now) == 0);
    zf_test_unlink(dir, "faucet_destroyed.flag");
    zf_test_unlink(dir, "faucet_expiry.state");
}

static void zf_test_expiry_invalid(const char *dir)
{
    struct zf_expiry ex;
    ZF_CHECK(zf_expiry_init(&ex, dir, 0, 100));
    ZF_CHECK(ex.expires_unix == 100 + ZF_SECS_PER_DAY);
    ZF_CHECK(!zf_expiry_init(&ex, dir, 30, 99));
    ZF_CHECK(zf_test_write_file(dir, "faucet_expiry.state", "launch=100\nexpires=99999999\n"));
    ZF_CHECK(!zf_expiry_init(&ex, dir, 30, 100));
    ZF_CHECK(zf_test_write_file(dir, "faucet_expiry.state", "launch=100\nexpires=200\nextra\n"));
    ZF_CHECK(!zf_expiry_init(&ex, dir, 30, 150));
    zf_test_unlink(dir, "faucet_expiry.state");
}

static void zf_test_rate_persistence(const char *dir)
{
    static struct zf_rate rate;
    ZF_CHECK(zf_rate_init(&rate, dir, 2, 600, 120, 1000));
    ZF_CHECK(zf_rate_record(&rate, zf_test_tm, "127.0.0.1", 1, "", 1000));
    ZF_CHECK(zf_rate_finish(&rate, ZF_SEND_UNCERTAIN, "", 1001));
    ZF_CHECK(zf_rate_init(&rate, dir, 2, 600, 120, 1002));
    ZF_CHECK(zf_rate_check(&rate, zf_test_tm, "127.0.0.1", 1, 1002) == 599);
    ZF_CHECK(rate.count == 1 && !rate.recent_count);
    ZF_CHECK(zf_rate_record(&rate, zf_test_t2, "127.0.0.2", 1, "", 1002));
    ZF_CHECK(zf_rate_finish(&rate, ZF_SEND_FAILED, "", 1002));
    ZF_CHECK(!zf_rate_check(&rate, zf_test_t2, "127.0.0.2", 1, 1002));
    ZF_CHECK(zf_rate_record(&rate, zf_test_t2, "127.0.0.2", 1, "", 1002));
    ZF_CHECK(zf_rate_finish(&rate, ZF_SEND_OK, zf_test_txid, 1003));
    ZF_CHECK(zf_rate_init(&rate, dir, 2, 600, 120, 1003));
    ZF_CHECK(rate.count == 2 && rate.recent_count == 1 && rate.total == 2);
    ZF_CHECK(!strcmp(rate.recent[0].txid, zf_test_txid) && rate.recent[0].at == 1003);
    ZF_CHECK(zf_test_write_file(dir, "faucet_rate.state", "zf-rate-v1\n1003 1 garbage\n"));
    ZF_CHECK(!zf_rate_init(&rate, dir, 2, 600, 120, 1004));
    zf_test_unlink(dir, "faucet_rate.state");
}

static void zf_test_auth(const char *dir)
{
    struct zf_rpc rpc = {0};
    char path[ZF_PATH_CAP];
    ZF_CHECK(zf_test_write_file(dir, ".cookie", "__cookie__:fixture-token\r\n"));
    ZF_CHECK(zf_rpc_load_auth(&rpc, dir, NULL, NULL, NULL) && !strcmp(rpc.auth, "__cookie__:fixture-token"));
    ZF_CHECK(zf_test_write_file(dir, "test.conf", "# test\r\n rpcuser = fixture \r\nrpcpassword= some:pass\r\n"));
    ZF_CHECK(zf_state_path(path, dir, "test.conf"));
    ZF_CHECK(zf_rpc_load_auth(&rpc, NULL, path, NULL, NULL) && !strcmp(rpc.auth, "fixture:some:pass"));
    ZF_CHECK(zf_rpc_load_auth(&rpc, NULL, NULL, "explicit", "test") && !strcmp(rpc.auth, "explicit:test"));
    ZF_CHECK(!zf_rpc_load_auth(&rpc, NULL, NULL, "bad:user", "test") && !*rpc.auth);
    ZF_CHECK(!zf_rpc_load_auth(&rpc, NULL, NULL, "explicit", NULL));
    ZF_CHECK(zf_test_write_file(dir, ".cookie", "__cookie__:fixture-token\n\n"));
    ZF_CHECK(!zf_rpc_load_auth(&rpc, dir, NULL, NULL, NULL) && !*rpc.auth);
    zf_test_unlink(dir, "test.conf");
    zf_test_unlink(dir, ".cookie");
}

static void zf_test_http(void)
{
    char body[160], address[ZF_ADDRESS_CAP];
    snprintf(body, sizeof(body), " {\"address\":\"%s\"}", zf_test_tm);
    ZF_CHECK(zf_http_extract_address(body, address, sizeof(address)) && !strcmp(address, zf_test_tm));
    snprintf(body, sizeof(body), "address=%%74%s", zf_test_tm + 1);
    ZF_CHECK(zf_http_extract_address(body, address, sizeof(address)) && !strcmp(address, zf_test_tm));
    ZF_CHECK(!zf_http_extract_address(body, address, 5));
    ZF_CHECK(!zf_http_extract_address("address=tm%00x", address, sizeof(address)));
    ZF_CHECK(!zf_http_extract_address("address=tm%3", address, sizeof(address)));
    ZF_CHECK(!zf_http_extract_address("address=tm%xy", address, sizeof(address)));
    ZF_CHECK(!zf_http_extract_address("address=tm&address=xx", address, sizeof(address)));
    ZF_CHECK(!zf_http_extract_address("{\"elsewhere\":{\"address\":\"some\"}}", address, sizeof(address)));
    struct zf_http_headers headers = {0};
    ZF_CHECK(zf_http_header("Content-Length: 34", 18, &headers) && headers.length == 34);
    ZF_CHECK(!zf_http_header("Content-Length: 34", 18, &headers));
    ZF_CHECK(!zf_http_header("Transfer-Encoding: chunked", 26, &headers));
    ZF_CHECK(!zf_http_header(" Content-Length: 34", 19, &headers));
}

static void zf_test_state(void)
{
    char dir[ZF_PATH_CAP];
    bool created = zf_test_temp_dir(dir);
    ZF_CHECK(created);
    if (!created) return;
    ZF_CHECK(zf_state_lock(dir));
    ZF_CHECK(!zf_state_lock(dir));
    zf_test_expiry(dir);
    zf_test_expiry_invalid(dir);
    zf_test_rate_persistence(dir);
    zf_test_auth(dir);
    zf_state_unlock();
    zf_test_unlink(dir, "faucet.lock");
    ZF_CHECK(zf_test_remove_dir(dir));
}

int zf_self_test(void)
{
    zf_checks = zf_failures = 0;
    if (!zf_net_start()) {
        fputs("FAIL: Could not initialize sockets for faucet tests.\n", stderr);
        return EXIT_FAILURE;
    }
    zf_test_addresses();
    zf_test_chain();
    zf_test_encoding();
    zf_test_json();
    zf_test_amounts();
    zf_test_rate_limits();
    zf_test_rate_ring();
    zf_test_rate_tables();
    zf_test_http();
    zf_test_state();
    zf_net_stop();
    printf("%s: %u of %u faucet checks passed.\n", zf_failures ? "FAIL" : "PASS",
           zf_checks - zf_failures, zf_checks);
    return zf_failures ? EXIT_FAILURE : EXIT_SUCCESS;
}

#ifdef ZF_TEST_MAIN
int main(void)
{
    return zf_self_test();
}
#endif
