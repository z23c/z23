/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Exercise faucet validation, rate limits, and local HTTP and RPC fixtures.
 */
#include "zf.h"

#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#endif

static const char zf_test_tm[] = "tm111111111111111111111111111111111";
static const char zf_test_t2[] = "t2111111111111111111111111111111111";
static const char zf_test_iron_t[] = "N3tyusCY88JysF13Q9W7xAtEo9Sgk5hhQT3zfB";
static const char zf_test_sapling[] =
    "ztestsapling1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
static const char zf_test_iron[] =
    "ziron1atsuvqeuagmcdj89sflj82pgtqp3pl5n0fl2mxjz7cqrkx0ahlamk7x2709szvj6ggsncm7dn73";
static const char zf_test_iron_sapling[] =
    "zironsapling1l8eg2eecn8nem2zns5t9k403arhjskg7kx0zy54ng64zx6sycwyanckv9w686zks5frgv2gfpcu";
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
    ZF_CHECK(zf_addr_classify(zf_test_iron_t) == ZF_ADDR_TRANSPARENT);
    ZF_CHECK(zf_addr_classify(zf_test_sapling) == ZF_ADDR_SAPLING);
    ZF_CHECK(zf_addr_classify(zf_test_iron) == ZF_ADDR_SAPLING);
    ZF_CHECK(zf_addr_classify(zf_test_iron_sapling) == ZF_ADDR_SAPLING);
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
    memcpy(address, zf_test_sapling, sizeof(zf_test_sapling));
    address[20] = 'Q';
    ZF_CHECK(zf_addr_classify(address) == ZF_ADDR_INVALID);
    address[20] = '1';
    ZF_CHECK(zf_addr_classify(address) == ZF_ADDR_INVALID);
}

static void zf_test_chain(void)
{
    ZF_CHECK(zf_chain_is_safe_testnet("test"));
    ZF_CHECK(zf_chain_is_safe_testnet("regtest"));
    ZF_CHECK(zf_chain_is_safe_testnet("ironwood-rel2"));
    const char *bad[] = { NULL, "", "main", "mainnet", "testnet", "ironwood", "TEST", "test\n", " test" };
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
        memcpy(address, zf_test_tm, sizeof(zf_test_tm));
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

static void zf_test_sha256(void)
{
    static const uint8_t abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    static const uint8_t multiblock[32] = {
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
        0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1
    };
    static const uint8_t message[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    uint8_t hash[32];
    zf_sha256((const uint8_t *)"abc", 3, hash);
    ZF_CHECK(!memcmp(hash, abc, sizeof(hash)));
    zf_sha256(message, sizeof(message) - 1, hash);
    ZF_CHECK(!memcmp(hash, multiblock, sizeof(hash)));
    memset(hash, 0, sizeof(hash));
    ZF_CHECK(zf_pow_leading_zeros(hash) == 256);
    hash[31] = 1;
    ZF_CHECK(zf_pow_leading_zeros(hash) == 255);
    hash[1] = 0x10;
    ZF_CHECK(zf_pow_leading_zeros(hash) == 11);
    hash[0] = 0x80;
    ZF_CHECK(zf_pow_leading_zeros(hash) == 0);
}

static void zf_test_pow(void)
{
    const char *token = "0123456789abcdef0123456789abcdef";
    int difficulty;
    ZF_CHECK(zf_pow_parse_bits(NULL, &difficulty) && difficulty == 18);
    ZF_CHECK(zf_pow_parse_bits("24", &difficulty) && difficulty == 24);
    ZF_CHECK(!zf_pow_parse_bits("-1", &difficulty));
    ZF_CHECK(!zf_pow_parse_bits("25", &difficulty));
    uint64_t nonce = 0;
    ZF_CHECK(zf_pow_solve(token, zf_test_tm, 12, 100000, &nonce));
    ZF_CHECK(zf_pow_verify(token, zf_test_tm, nonce, 12));
    ZF_CHECK(!zf_pow_verify(token, zf_test_t2, nonce, 12));
    ZF_CHECK(!zf_pow_solve(token, zf_test_tm, 12, nonce, &nonce));
    ZF_CHECK(!zf_pow_solve(token, zf_test_tm, 0, 0, &nonce));
    ZF_CHECK(zf_pow_solve(token, zf_test_tm, 0, 1, &nonce) && nonce == 0);
    char text[160];
    uint8_t hash[32];
    snprintf(text, sizeof(text), "%s:%s:18446744073709551615", token, zf_test_sapling);
    zf_sha256((const uint8_t *)text, strlen(text), hash);
    int bits = zf_pow_leading_zeros(hash);
    ZF_CHECK(zf_pow_verify(token, zf_test_sapling, UINT64_MAX, bits));
    ZF_CHECK(!zf_pow_verify(token, zf_test_sapling, UINT64_MAX, bits + 1));
}

static zf_socket zf_test_listen(uint16_t *port)
{
    struct sockaddr_in ep = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(ep);
    zf_socket listener = zf_socket_open(AF_INET);
    if (listener == ZF_BAD_SOCKET) return listener;
    if (!bind(listener, (const struct sockaddr *)&ep, size) &&
        !listen(listener, 1) && !getsockname(listener, (struct sockaddr *)&ep, &size)) {
        *port = ntohs(ep.sin_port);
        return listener;
    }
    zf_socket_close(listener);
    return ZF_BAD_SOCKET;
}

static zf_socket zf_test_connect(uint16_t port)
{
    struct sockaddr_in ep = {
        .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    zf_socket client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (client == ZF_BAD_SOCKET) return client;
    if (!connect(client, (const struct sockaddr *)&ep, sizeof(ep)) && zf_socket_nonblocking(client)) return client;
    zf_socket_close(client);
    return ZF_BAD_SOCKET;
}

static bool zf_test_read_http(zf_socket client, char *response, size_t cap)
{
    int64_t deadline = zf_monotonic_ms() + 2000;
    size_t used = 0;
    while (used < cap - 1) {
        int n = zf_socket_recv(client, response + used, cap - 1 - used, deadline, NULL, NULL);
        if (n < 0) return false;
        response[used + (size_t)n] = '\0';
        if (!n) return used > 0;
        used += (size_t)n;
    }
    return false;
}

static int zf_test_http_status(zf_socket client, char json[1024])
{
    char response[1024];
    if (!zf_test_read_http(client, response, sizeof(response))) return 0;
    const char *data = strstr(response, "\r\n\r\n");
    int code = 0;
    if (!data || sscanf(response, "HTTP/1.1 %d", &code) != 1) return 0;
    snprintf(json, 1024, "%s", data + 4);
    return code;
}

static bool zf_test_send_http(zf_socket client, const char *path, const char *body, int64_t deadline)
{
    char request[512];
    int len = snprintf(request, sizeof(request), "%s %s HTTP/1.1\r\nHost: localhost\r\n"
                       "Content-Length: %zu\r\n\r\n%s", body ? "POST" : "GET", path,
                       body ? strlen(body) : 0, body ? body : "");
    return len > 0 && (size_t)len < sizeof(request) &&
           zf_socket_send(client, request, (size_t)len, deadline, NULL, NULL);
}

static int zf_test_request(struct zf_service *service, const char *path, const char *body, char json[1024])
{
    uint16_t port = 0;
    zf_socket listener = zf_test_listen(&port);
    if (listener == ZF_BAD_SOCKET) return 0;
    zf_socket client = zf_test_connect(port);
    int64_t deadline = zf_monotonic_ms() + 2000;
    zf_socket server = ZF_BAD_SOCKET;
    if (client != ZF_BAD_SOCKET && zf_socket_wait(listener, false, deadline, NULL, NULL) == 1)
        server = accept(listener, NULL, NULL);
    zf_socket_close(listener);
    bool sent = client != ZF_BAD_SOCKET && server != ZF_BAD_SOCKET && zf_socket_nonblocking(server) &&
                zf_test_send_http(client, path, body, deadline);
    if (sent) zf_http_handle(service, server, "127.0.0.1");
    if (server != ZF_BAD_SOCKET) zf_socket_close(server);
    int code = sent ? zf_test_http_status(client, json) : 0;
    if (client != ZF_BAD_SOCKET) zf_socket_close(client);
    if (!code)
        fprintf(stderr, "Faucet HTTP test received no response for %s (connected=%d, accepted=%d, sent=%d).\n",
                path, client != ZF_BAD_SOCKET, server != ZF_BAD_SOCKET, sent);
    return code;
}

struct zf_test_rpc { zf_socket listener; const char *address; };

static bool zf_test_rpc_request(zf_socket client, const char *expected, int64_t deadline)
{
    char request[1024];
    size_t used = 0, expected_len = strlen(expected);
    while (used < sizeof(request) - 1) {
        int n = zf_socket_recv(client, request + used, sizeof(request) - 1 - used, deadline, NULL, NULL);
        if (n <= 0) return false;
        used += (size_t)n;
        request[used] = '\0';
        const char *header_end = strstr(request, "\r\n\r\n");
        if (header_end && (size_t)(request + used - (header_end + 4)) >= expected_len)
            return !strcmp(header_end + 4, expected);
    }
    return false;
}

static bool zf_test_rpc_reply(zf_socket listener, const char *method, const char *params, const char *result)
{
    int64_t deadline = zf_monotonic_ms() + 4000;
    if (zf_socket_wait(listener, false, deadline, NULL, NULL) != 1) return false;
    zf_socket client = accept(listener, NULL, NULL);
    if (client == ZF_BAD_SOCKET) return false;
    char expected[256], response[384], body[256];
    snprintf(expected, sizeof(expected), "{\"jsonrpc\":\"1.1\",\"id\":1,\"method\":\"%s\",\"params\":%s}",
             method, params);
    snprintf(body, sizeof(body), "{\"result\":%s,\"error\":null,\"id\":1}", result);
    int len = snprintf(response, sizeof(response), "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n"
                       "Connection: close\r\n\r\n%s", strlen(body), body);
    bool ok = zf_socket_nonblocking(client) && zf_test_rpc_request(client, expected, deadline) &&
              len > 0 && (size_t)len < sizeof(response) &&
              zf_socket_send(client, response, (size_t)len, deadline, NULL, NULL);
    zf_socket_close(client);
    return ok;
}

static bool zf_test_rpc_run(const struct zf_test_rpc *fixture)
{
    char params[128], result[ZF_TXID_CAP + 2];
    snprintf(params, sizeof(params), "[\"%s\",0.10000000]", fixture->address);
    snprintf(result, sizeof(result), "\"%s\"", zf_test_txid);
    return zf_test_rpc_reply(fixture->listener, "getblockchaininfo", "[]", "{\"chain\":\"test\",\"blocks\":1}") &&
           zf_test_rpc_reply(fixture->listener, "sendtoaddress", params, result);
}

#ifdef _WIN32
static unsigned __stdcall zf_test_rpc_worker(void *data)
{
    return zf_test_rpc_run(data) ? EXIT_SUCCESS : EXIT_FAILURE;
}
#endif

static void zf_test_payout(struct zf_service *service, const char *address, const char *body)
{
    struct zf_test_rpc fixture = {zf_test_listen(&service->rpc.port), address};
    ZF_CHECK(fixture.listener != ZF_BAD_SOCKET);
    if (fixture.listener == ZF_BAD_SOCKET) return;
#ifdef _WIN32
    HANDLE worker = (HANDLE)_beginthreadex(NULL, 0, zf_test_rpc_worker, &fixture, 0, NULL);
    bool started = worker != NULL;
#else
    pid_t worker = fork();
    if (!worker) _exit(zf_test_rpc_run(&fixture) ? EXIT_SUCCESS : EXIT_FAILURE);
    bool started = worker > 0;
#endif
    ZF_CHECK(started);
    if (started) {
        char json[1024], txid[ZF_TXID_CAP];
        int code = zf_test_request(service, "/drip", body, json);
        if (code && code != 200) fprintf(stderr, "Faucet payout fixture returned HTTP %d %s\n", code, json);
        ZF_CHECK(code == 200 &&
                 zf_json_find_string(json, "txid", txid, sizeof(txid)) && !strcmp(txid, zf_test_txid));
#ifdef _WIN32
        DWORD status = EXIT_FAILURE;
        ZF_CHECK(WaitForSingleObject(worker, INFINITE) == WAIT_OBJECT_0 &&
                 GetExitCodeThread(worker, &status) && status == EXIT_SUCCESS);
        CloseHandle(worker);
#else
        int status;
        ZF_CHECK(waitpid(worker, &status, 0) == worker && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
#endif
    }
    zf_socket_close(fixture.listener);
}

static bool zf_test_get_challenge(struct zf_service *service, char token[ZF_CHALLENGE_CAP])
{
    char json[1024];
    double bits, ttl;
    bool ok;
    return zf_test_request(service, "/challenge", NULL, json) == 200 &&
           zf_json_find_bool(json, "ok", &ok) && ok &&
           zf_json_find_number(json, "pow_bits", &bits) && bits == service->pow_bits &&
           zf_json_find_number(json, "expires_in", &ttl) && ttl == ZF_CHALLENGE_TTL &&
           zf_json_find_string(json, "challenge", token, ZF_CHALLENGE_CAP) &&
           strspn(token, "0123456789abcdef") == ZF_CHALLENGE_CAP - 1;
}

static void zf_test_proof_body(char body[256], const char *token, uint64_t nonce)
{
    snprintf(body, 256, "{\"address\":\"%s\",\"challenge\":\"%s\",\"pow_nonce\":%" PRIu64 "}",
             zf_test_tm, token, nonce);
}

static void zf_test_pow_rejections(struct zf_service *service)
{
    char token[ZF_CHALLENGE_CAP], body[256], json[1024];
    uint64_t nonce = 0;
    snprintf(body, sizeof(body), "address=%s", zf_test_tm);
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 400 && strstr(json, "challenge is required"));
    bool issued = zf_test_get_challenge(service, token);
    ZF_CHECK(issued);
    if (!issued) return;
    while (zf_pow_verify(token, zf_test_tm, nonce, service->pow_bits)) ++nonce;
    zf_test_proof_body(body, token, nonce);
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 400 && strstr(json, "proof failed"));
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 400 && strstr(json, "already used"));
    issued = zf_test_get_challenge(service, token);
    ZF_CHECK(issued);
    if (!issued) return;
    service->challenges[0].expires_ms = zf_monotonic_ms();
    zf_test_proof_body(body, token, 0);
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 400 && strstr(json, "expired"));
    issued = zf_test_get_challenge(service, token);
    ZF_CHECK(issued);
    if (!issued) return;
    snprintf(body, sizeof(body), "address=%s&challenge=%s&pow_nonce=18446744073709551616", zf_test_tm, token);
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 400 && strstr(json, "unsigned 64-bit"));
    zf_test_proof_body(body, token, 0);
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 400 && strstr(json, "already used"));
}

static void zf_test_pow_success(struct zf_service *service)
{
    char token[ZF_CHALLENGE_CAP], body[256], json[1024];
    uint64_t nonce;
    bool solved = zf_test_get_challenge(service, token) &&
                  zf_pow_solve(token, zf_test_tm, service->pow_bits, 100000, &nonce);
    ZF_CHECK(solved);
    if (!solved) return;
    snprintf(body, sizeof(body), "address=invalid&challenge=%s&pow_nonce=%" PRIu64, token, nonce);
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 400 && strstr(json, "Enter a transparent"));
    zf_test_proof_body(body, token, nonce);
    zf_test_payout(service, zf_test_tm, body);
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 400 && strstr(json, "already used"));
    solved = zf_test_get_challenge(service, token) &&
             zf_pow_solve(token, zf_test_tm, service->pow_bits, 100000, &nonce);
    ZF_CHECK(solved);
    if (!solved) return;
    snprintf(body, sizeof(body), "challenge=%s&pow_nonce=%" PRIu64 "&address=%s", token, nonce, zf_test_tm);
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 429 && strstr(json, "Drip rate limit"));
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 400 && strstr(json, "already used"));
}

static void zf_test_pow_capacity(struct zf_service *service)
{
    char first[ZF_CHALLENGE_CAP], token[ZF_CHALLENGE_CAP], body[256], json[1024];
    bool filled = zf_test_get_challenge(service, first);
    for (size_t i = 1; filled && i < ZF_CHALLENGE_SLOTS; ++i)
        filled = zf_test_get_challenge(service, token) && strcmp(first, token);
    ZF_CHECK(filled);
    if (!filled) return;
    ZF_CHECK(zf_test_request(service, "/challenge", NULL, json) == 429 && strstr(json, "All challenge slots"));
    snprintf(body, sizeof(body), "address=%s&challenge=%s", zf_test_tm, first);
    ZF_CHECK(zf_test_request(service, "/drip", body, json) == 400 && strstr(json, "unsigned 64-bit"));
    ZF_CHECK(zf_test_get_challenge(service, token) && strcmp(first, token));
}

static void zf_test_pow_routes(void)
{
    static struct zf_service service;
    memset(&service, 0, sizeof(service));
    service.pow_bits = 8;
    service.drip = ZF_DEFAULT_DRIP;
    service.time_start = zf_wall_now();
    service.monotonic_start = zf_monotonic_ms();
    service.next_probe_ms = INT64_MAX;
    service.expiry.expires_unix = service.time_start + ZF_SECS_PER_DAY;
    memcpy(service.rpc.host, "127.0.0.1", sizeof("127.0.0.1"));
    memcpy(service.rpc.auth, "fixture:test", sizeof("fixture:test"));
    ZF_CHECK(zf_rate_init(&service.rate, NULL, ZF_DEFAULT_BUDGET, 600, 120, service.time_start));
    char json[1024];
    double bits;
    ZF_CHECK(zf_test_request(&service, "/status", NULL, json) == 200 &&
             zf_json_find_number(json, "pow_bits", &bits) && bits == 8);
    zf_test_pow_rejections(&service);
    zf_test_pow_success(&service);
    zf_test_pow_capacity(&service);

    ZF_CHECK(zf_pow_parse_bits("0", &service.pow_bits) && service.pow_bits == 0);
    char token[ZF_CHALLENGE_CAP], body[256];
    ZF_CHECK(zf_test_get_challenge(&service, token));
    ZF_CHECK(zf_rate_init(&service.rate, NULL, ZF_DEFAULT_BUDGET, 600, 120, service.time_start));
    snprintf(body, sizeof(body), "address=%s", zf_test_t2);
    zf_test_payout(&service, zf_test_t2, body);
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
    zf_test_sha256();
    zf_test_pow();
    zf_test_pow_routes();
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
