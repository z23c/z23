/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove the 74-column impact receipt and Markdown badge embed. */
#include "test/test_core.h"
#include "command/native_contrib_receipt.h"

#include <string.h>

static const char k_oid[] = "a60f0600df0123456789abcdef0123456789abcd";

static void put_key(char *dst, const char *head, const char *tail)
{
    int i;
    for (i = 0; i < 64; i++) dst[i] = '0';
    dst[0] = head[0]; dst[1] = head[1]; dst[2] = head[2]; dst[3] = head[3];
    dst[60] = tail[0]; dst[61] = tail[1]; dst[62] = tail[2]; dst[63] = tail[3];
    dst[64] = '\0';
}

static void fill(struct zcl_contrib_receipt_input *in)
{
    memset(in, 0, sizeof *in);
    memcpy(in->commit_oid, k_oid, sizeof k_oid);
    memcpy(in->mission_id, "windows-exe", 12);
    in->mission_cleared = 90;
    in->mission_total = 120;
    in->volunteer_mission_cleared = 14;
    in->win32_cards_cleared = 1;
    in->assertions_added = 6;
    in->binary_bytes_delta = -312;
    in->sync_ms_delta = -18;
    put_key(in->author_pubkey, "a94f", "e21c");
    put_key(in->reviewer_pubkey, "abcd", "ef01");
    put_key(in->verifier_pubkeys[0], "1111", "2222");
    put_key(in->verifier_pubkeys[1], "3333", "4444");
    in->attempt_number = 1;
    in->effective_tokens = 4120;
    in->first_try_land_bps = 9420;
    in->active_streak_days = 12;
}

static int ascii_ok(const char *s)
{
    size_t i;
    for (i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c != '\n' && (c < 0x20 || c >= 0x7f)) return 0;
    }
    return 1;
}

static int boxed_ok(const char *s)
{
    const char *p = s;
    int borders = 0;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t n = nl != NULL ? (size_t)(nl - p) : strlen(p);
        size_t i;
        if ((p[0] == '+' || p[0] == '|') && n > 0) {
            if (n != 74 || p[n - 1] != p[0]) return 0;
            if (p[0] == '+') {
                borders++;
                for (i = 1; i + 1 < n; i++) {
                    if (p[i] != '-') return 0;
                }
            }
        }
        if (nl == NULL) break;
        p = nl + 1;
    }
    return borders == 2;
}

static int t_full(void)
{
    int failures = 0;
    struct zcl_contrib_receipt_input in;
    char out[4096];
    char url[160];
    size_t n = 0;
    int rc;
    fill(&in);
    rc = zcl_contrib_receipt_format_ascii(&in, out, sizeof out, &n);
    snprintf(url, sizeof url, "https://z23.sh/explorer/contrib?key=%s", in.author_pubkey);
    TEST_CASE("four-actor receipt is a 74-column ASCII box with the proof URL") {
        ASSERT(rc);
        ASSERT_EQ(n, strlen(out));
        ASSERT(ascii_ok(out));
        ASSERT(boxed_ok(out));
        ASSERT(strstr(out, "Z23 VERIFIED IMPACT RECEIPT") != NULL);
        ASSERT(strstr(out, "a60f0600 (1st)") != NULL);
        ASSERT(strstr(out, "windows-exe") != NULL);
        ASSERT(strstr(out, "[##################......] 90/120 (75.0%)") != NULL);
        ASSERT(strstr(out, "14/120 blockers (11.7% of mission)") != NULL);
        ASSERT(strstr(out, "+1 Win32 | +6 assertions | -312 B binary | -18 ms sync") != NULL);
        ASSERT(strstr(out, "Author a94f..e21c") != NULL);
        ASSERT(strstr(out, "CPU-Verify 1111..2222, 3333..4444") != NULL);
        ASSERT(strstr(out, "Reviewer abcd..ef01") != NULL);
        ASSERT(strstr(out, "4120 tok (1st-try) | 94.2% 1st-try | 12d streak") != NULL);
        ASSERT(strstr(out, url) != NULL);
        ASSERT(strstr(out, "Proof: https://z23.sh/explorer/contrib") != NULL);
    } TEST_END
    return failures;
}

static int t_zero(void)
{
    int failures = 0;
    struct zcl_contrib_receipt_input in;
    char out[4096];
    size_t n = 0;
    fill(&in);
    in.mission_total = 0;
    in.mission_cleared = 5;
    in.volunteer_mission_cleared = 14;
    TEST_CASE("a zero mission total renders 0.0% and an empty bar") {
        ASSERT(zcl_contrib_receipt_format_ascii(&in, out, sizeof out, &n));
        ASSERT(strstr(out, "[........................]") != NULL);
        ASSERT(strstr(out, "5/0 (0.0%)") != NULL);
        ASSERT(strstr(out, "14/0 blockers (0.0% of mission)") != NULL);
        ASSERT(ascii_ok(out));
        ASSERT(boxed_ok(out));
    } TEST_END
    return failures;
}

static int t_omit(void)
{
    int failures = 0;
    struct zcl_contrib_receipt_input in;
    char out[4096];
    size_t n = 0;
    fill(&in);
    memset(in.reviewer_pubkey, 0, sizeof in.reviewer_pubkey);
    memset(in.verifier_pubkeys, 0, sizeof in.verifier_pubkeys);
    TEST_CASE("empty reviewer and verifiers are omitted") {
        ASSERT(zcl_contrib_receipt_format_ascii(&in, out, sizeof out, &n));
        ASSERT(strstr(out, "Author a94f..e21c") != NULL);
        ASSERT(strstr(out, "CPU-Verify") == NULL);
        ASSERT(strstr(out, "Reviewer") == NULL);
    } TEST_END
    return failures;
}

static int t_closed(void)
{
    int failures = 0;
    struct zcl_contrib_receipt_input in;
    char big[4096];
    char tiny[64];
    size_t n = 0;
    size_t full = 0;
    size_t i;
    fill(&in);
    TEST_CASE("a short buffer and invalid fields fail closed") {
        ASSERT(zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &full));
        ASSERT(full > 8);
        memset(tiny, 0xA5, sizeof tiny);
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, tiny, 8, &n));
        ASSERT_EQ(tiny[0], '\0');
        ASSERT_EQ(n, 0);
        for (i = 8; i < sizeof tiny; i++)
            ASSERT_EQ((unsigned char)tiny[i], 0xA5);
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, full, &n));
        ASSERT_EQ(big[0], '\0');
        ASSERT(!zcl_contrib_receipt_format_ascii(NULL, big, sizeof big, &n));
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, NULL, 32, &n));
        memcpy(in.commit_oid, "abc", 4);
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        fill(&in);
        in.commit_oid[0] = 'G';
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        fill(&in);
        memcpy(in.mission_id, "Windows", 8);
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        memcpy(in.mission_id, "win dows", 9);
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        memcpy(in.mission_id, "bad\"id", 7);
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        memcpy(in.mission_id, "<script>", 9);
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        memcpy(in.mission_id, "win\ndows", 8);
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        fill(&in);
        in.author_pubkey[0] = 'A';
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        fill(&in);
        in.author_pubkey[63] = '\0';
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        fill(&in);
        memcpy(in.reviewer_pubkey, "zz", 3);
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        fill(&in);
        in.verifier_pubkeys[0][0] = 'B';
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        fill(&in);
        in.first_try_land_bps = 10001;
        ASSERT(!zcl_contrib_receipt_format_ascii(&in, big, sizeof big, &n));
        ASSERT_EQ(big[0], '\0');
    } TEST_END
    return failures;
}

static int t_badges(void)
{
    int failures = 0;
    char out[512];
    char expect[512];
    char key[65];
    size_t n = 0;
    put_key(key, "a94f", "e21c");
    TEST_CASE("markdown badges emit the key and mission embeds") {
        snprintf(expect, sizeof expect, "[![Z23 Verified](https://z23.sh/api/v1/contrib/badge.svg?key=%s)](https://z23.sh/explorer/contrib?key=%s)", key, key);
        ASSERT(zcl_contrib_badge_markdown(key, "", out, sizeof out, &n));
        ASSERT_STR_EQ(out, expect);
        ASSERT(strstr(out, "?key=") != NULL);
        snprintf(expect, sizeof expect, "[![Z23 Mission: windows-exe](https://z23.sh/api/v1/contrib/badge.svg?mission=windows-exe)](https://z23.sh/explorer/contrib)");
        ASSERT(zcl_contrib_badge_markdown("", "windows-exe", out, sizeof out, &n));
        ASSERT_STR_EQ(out, expect);
        ASSERT(strstr(out, "?mission=windows-exe") != NULL);
    } TEST_END
    return failures;
}

static int t_badge_reject(void)
{
    int failures = 0;
    char out[512];
    char key[65];
    char upper[65];
    char shortk[64];
    char slug[40];
    size_t n = 0;
    int i;
    put_key(key, "a94f", "e21c");
    TEST_CASE("badge inputs that are empty or injectable fail closed") {
        memcpy(upper, key, 65);
        upper[0] = 'A';
        memcpy(shortk, key, 63);
        shortk[63] = '\0';
        ASSERT(!zcl_contrib_badge_markdown(upper, "windows-exe", out, sizeof out, &n));
        ASSERT_EQ(out[0], '\0');
        ASSERT(!zcl_contrib_badge_markdown(shortk, "windows-exe", out, sizeof out, &n));
        ASSERT(!zcl_contrib_badge_markdown("<script>", NULL, out, sizeof out, &n));
        ASSERT(!zcl_contrib_badge_markdown(NULL, "<script>", out, sizeof out, &n));
        ASSERT(!zcl_contrib_badge_markdown(NULL, "bad\"slug", out, sizeof out, &n));
        ASSERT(!zcl_contrib_badge_markdown(NULL, "win dows", out, sizeof out, &n));
        ASSERT(!zcl_contrib_badge_markdown(NULL, "Windows", out, sizeof out, &n));
        ASSERT(!zcl_contrib_badge_markdown("", "", out, sizeof out, &n));
        ASSERT(!zcl_contrib_badge_markdown(NULL, NULL, out, sizeof out, &n));
        ASSERT(!zcl_contrib_badge_markdown(key, "windows-exe", NULL, 32, &n));
        for (i = 0; i < 31; i++) slug[i] = 'a';
        slug[31] = '\0';
        ASSERT(zcl_contrib_badge_markdown(NULL, slug, out, sizeof out, &n));
        slug[31] = 'c';
        slug[32] = '\0';
        ASSERT(!zcl_contrib_badge_markdown("", slug, out, sizeof out, &n));
    } TEST_END
    return failures;
}

int test_contrib_receipt(void)
{
    int failures = 0;
    failures += t_full();
    failures += t_zero();
    failures += t_omit();
    failures += t_closed();
    failures += t_badges();
    failures += t_badge_reject();
    return failures;
}
