/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove the shareable ASCII/Markdown volunteer impact card:
 * exact render, sanitization, proof-URL safety, and fail-closed buffers. */
#include "test/test_core.h"
#include "command/native_contrib_card.h"

#include <string.h>

static const char k_key[] =
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
static const char k_join[] = "z23 contrib probe && z23 contrib init";

static void t_fill(struct zcl_contrib_card_input *in)
{
    memset(in, 0, sizeof *in);
    memcpy(in->pubkey_hex, k_key, sizeof k_key);
    memcpy(in->handle, "ada", 4);
    in->tier = 2;
    in->landed_slices = 36;
    in->first_try_pct = 86;
    in->current_streak_days = 12;
    in->assertions_added = 1234;
    in->defects_resolved = 56;
    in->commons_repros = 7;
    in->est_minutes_saved = 2400;
    memcpy(in->areas[0].area, "core", 5);
    in->areas[0].landed = 12;
    in->areas[0].assertions = 800;
    memcpy(in->areas[1].area, "engine", 7);
    in->areas[1].landed = 8;
    in->areas[1].assertions = 240;
    in->area_count = 2;
    memcpy(in->drivers[0].driver, "claude", 7);
    in->drivers[0].landed = 21;
    in->drivers[0].median_s = 180;
    memcpy(in->drivers[1].driver, "gpt", 4);
    in->drivers[1].landed = 9;
    in->drivers[1].median_s = 45;
    in->driver_count = 2;
}

static size_t t_max_line(const char *s)
{
    size_t i, max = 0;
    for (i = 0; s[i]; i++) {
        size_t len = 0;
        while (s[i + len] && s[i + len] != '\n')
            len++;
        if (len > max)
            max = len;
        i += len;
    }
    return max;
}

/* Every byte is printable ASCII or a newline; no control or 8-bit byte. */
static int t_printable(const char *s)
{
    size_t i;
    for (i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 && c != '\n')
            return 0;
        if (c >= 0x7f)
            return 0;
    }
    return 1;
}

static int t_has(const char *hay, const char *needle)
{
    return strstr(hay, needle) != NULL;
}

static int t_ascii_full(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    char out[2048];
    char key_row[96];
    size_t n;
    t_fill(&in);
    n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out, sizeof out);
    TEST_CASE("ascii card renders stats, areas, drivers, proof, join") {
        snprintf(key_row, sizeof key_row, "?key=%s", k_key);
        ASSERT(n > 0);
        ASSERT_EQ(n, strlen(out));
        ASSERT(t_has(out, "Z23 VOLUNTEER IMPACT CARD"));
        ASSERT(t_has(out, "ada"));
        ASSERT(t_has(out, "Builder"));
        ASSERT(t_has(out, "[######----] 60% to Architect"));
        ASSERT(t_has(out, "Landed: 36"));
        ASSERT(t_has(out, "First-try: 86%"));
        ASSERT(t_has(out, "Streak: 12d"));
        ASSERT(t_has(out, "+1234 assertions"));
        ASSERT(t_has(out, "56 defects"));
        ASSERT(t_has(out, "7 repros"));
        ASSERT(t_has(out, "~40h saved"));
        ASSERT(t_has(out, "Areas:"));
        ASSERT(t_has(out, "core"));
        ASSERT(t_has(out, "engine"));
        ASSERT(t_has(out, "Drivers:"));
        ASSERT(t_has(out, "claude"));
        ASSERT(t_has(out, "gpt"));
        ASSERT(t_has(out, "3m median"));
        ASSERT(t_has(out, "45s median"));
        ASSERT(t_has(out, "Proof: https://z23.sh/explorer/contrib"));
        ASSERT(t_has(out, key_row));
        ASSERT(t_has(out, "Join : "));
        ASSERT(t_has(out, k_join));
        ASSERT(t_printable(out));
        ASSERT(t_max_line(out) <= 74);
    } TEST_END
    return failures;
}

static int t_markdown_full(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    char out[2048];
    char link[192];
    size_t n;
    t_fill(&in);
    n = zcl_contrib_card_format(&in, ZCL_CCARD_MARKDOWN, out, sizeof out);
    TEST_CASE("markdown card renders tables, verify link, fenced join") {
        snprintf(link, sizeof link,
                 "[Verify on Z23 Explorer](%s?key=%s)",
                 ZCL_CCARD_PROOF_BASE_URL, k_key);
        ASSERT(n > 0);
        ASSERT_EQ(n, strlen(out));
        ASSERT(t_has(out, "### Z23 Impact Card - ada"));
        ASSERT(t_has(out, "**Tier:** Builder - [######----] 60% to Architect"));
        ASSERT(t_has(out, "| Landed | First-try | Streak | Assertions |"
                          " Defects | Repros | Saved |"));
        ASSERT(t_has(out, "| 36 | 86% | 12d | +1234 | 56 | 7 | ~40h |"));
        ASSERT(t_has(out, "| Area | Landed | Assertions |"));
        ASSERT(t_has(out, "| core | 12 | 800 |"));
        ASSERT(t_has(out, "| engine | 8 | 240 |"));
        ASSERT(t_has(out, "| Driver | Landed | Median |"));
        ASSERT(t_has(out, "| claude | 21 | 3m |"));
        ASSERT(t_has(out, "| gpt | 9 | 45s |"));
        ASSERT(t_has(out, link));
        ASSERT(t_has(out, "Join Z23:"));
        ASSERT(t_has(out, "```\n"));
        ASSERT(t_has(out, "z23 contrib probe && z23 contrib init"));
        ASSERT(t_printable(out));
    } TEST_END
    return failures;
}

static int t_tiers(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    char out[2048];
    size_t n;
    TEST_CASE("tier edges: scout progress and centurion completion") {
        t_fill(&in);
        in.tier = 0;
        in.landed_slices = 1;
        n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(t_has(out, "Scout"));
        ASSERT(t_has(out, "[###-------] 33% to Contributor"));
        in.tier = 5;
        in.landed_slices = 301;
        n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(t_has(out, "Centurion"));
        ASSERT(t_has(out, "[##########] 100%"));
        ASSERT(!t_has(out, "% to "));
    } TEST_END
    return failures;
}

static int t_tier_refusals(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    char out[2048];
    TEST_CASE("out-of-range tiers and counts are refused") {
        t_fill(&in);
        in.tier = -1;
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out,
                                          sizeof out), 0);
        in.tier = 6;
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out,
                                          sizeof out), 0);
        in.tier = 2;
        in.area_count = 5;
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out,
                                          sizeof out), 0);
        in.area_count = 2;
        in.driver_count = 5;
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out,
                                          sizeof out), 0);
    } TEST_END
    return failures;
}

static int t_handle_fallback(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    char out[2048];
    size_t n;
    TEST_CASE("empty handle falls back to the pubkey fingerprint") {
        t_fill(&in);
        memset(in.handle, 0, sizeof in.handle);
        n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(t_has(out, "0011..eeff"));
        ASSERT(!t_has(out, " ada "));
        n = zcl_contrib_card_format(&in, ZCL_CCARD_MARKDOWN, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(t_has(out, "### Z23 Impact Card - 0011..eeff"));
        memset(in.pubkey_hex, 0, sizeof in.pubkey_hex);
        n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(t_has(out, "volunteer"));
        memcpy(in.pubkey_hex, "00112233445566778899AABBCC", 26);
        n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(t_has(out, "volunteer"));
    } TEST_END
    return failures;
}

static int t_proof_gating(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    char out[2048];
    size_t n;
    TEST_CASE("missing or invalid pubkey omits the proof row safely") {
        t_fill(&in);
        memset(in.pubkey_hex, 0, sizeof in.pubkey_hex);
        n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(!t_has(out, "Proof:"));
        ASSERT(!t_has(out, "https://"));
        ASSERT(!t_has(out, "?key="));
        ASSERT(t_has(out, k_join));
        n = zcl_contrib_card_format(&in, ZCL_CCARD_MARKDOWN, out,
                                    sizeof out);
        ASSERT(n > 0);
        ASSERT(!t_has(out, "[Verify on Z23 Explorer]"));
        ASSERT(!t_has(out, "https://"));
        memcpy(in.pubkey_hex, k_key, 64);
        in.pubkey_hex[63] = 'A';
        n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(!t_has(out, "Proof:"));
        in.pubkey_hex[63] = 'g';
        n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(!t_has(out, "Proof:"));
    } TEST_END
    return failures;
}

static int t_url_safety(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    char out[2048];
    TEST_CASE("unsafe proof base urls fail closed; https override works") {
        t_fill(&in);
        memcpy(in.proof_base_url, "javascript:alert(1)", 20);
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out,
                                          sizeof out), 0);
        ASSERT_EQ(out[0], '\0');
        memcpy(in.proof_base_url, "http://z23.sh/x", 16);
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out,
                                          sizeof out), 0);
        memcpy(in.proof_base_url, "https://z23.sh/contrib note", 27);
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out,
                                          sizeof out), 0);
        memcpy(in.proof_base_url, "https://z23.sh/(x)", 19);
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out,
                                          sizeof out), 0);
        memcpy(in.proof_base_url, "https://z23.sh/v1/card", 23);
        ASSERT(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out,
                                       sizeof out) > 0);
        ASSERT(t_has(out, "Proof: https://z23.sh/v1/card"));
        ASSERT(zcl_contrib_card_format(&in, ZCL_CCARD_MARKDOWN, out,
                                       sizeof out) > 0);
        ASSERT(t_has(out, "[Verify on Z23 Explorer](https://z23.sh/v1/"
                          "card?key=0011"));
    } TEST_END
    return failures;
}

static int t_san_control(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    char out[2048];
    size_t n;
    TEST_CASE("control bytes are stripped from handle, area, driver") {
        t_fill(&in);
        memcpy(in.handle, "ev\x01il\x02h\x7f", 8);
        memcpy(in.areas[0].area, "co\x03re", 6);
        memcpy(in.drivers[0].driver, "cl\004a", 5);
        n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, out, sizeof out);
        ASSERT(n > 0);
        ASSERT(t_has(out, "evilh"));
        ASSERT(t_has(out, "core"));
        ASSERT(t_has(out, "cla"));
        ASSERT(t_printable(out));
    } TEST_END
    return failures;
}

static int t_san_markdown(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    char out[2048];
    size_t n;
    TEST_CASE("markdown control bytes are stripped; links cannot be forged") {
        t_fill(&in);
        memcpy(in.handle, "x|y`z[a](b)", 12);
        n = zcl_contrib_card_format(&in, ZCL_CCARD_MARKDOWN, out,
                                    sizeof out);
        ASSERT(n > 0);
        ASSERT(t_has(out, "### Z23 Impact Card - xyzab"));
        memcpy(in.handle, "[a](https://evil.example)", 26);
        n = zcl_contrib_card_format(&in, ZCL_CCARD_MARKDOWN, out,
                                    sizeof out);
        ASSERT(n > 0);
        ASSERT(t_has(out, "[Verify on Z23 Explorer](https://z23.sh/"
                          "explorer/contrib?key=0011"));
        ASSERT(t_has(out, "### Z23 Impact Card - ahttps://evil.example"));
        ASSERT(!t_has(out, "[a]"));
        ASSERT(!t_has(out, "](https://evil.example)"));
    } TEST_END
    return failures;
}

static int t_san_cells(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    char out[2048];
    size_t n;
    TEST_CASE("markdown tables sanitize area and driver cells") {
        t_fill(&in);
        memcpy(in.areas[0].area, "co|re`t", 7);
        memcpy(in.drivers[0].driver, "cl[a](u)", 8);
        n = zcl_contrib_card_format(&in, ZCL_CCARD_MARKDOWN, out,
                                    sizeof out);
        ASSERT(n > 0);
        ASSERT(t_has(out, "| coret | 12 | 800 |"));
        ASSERT(t_has(out, "| clau | 21 | 3m |"));
        ASSERT(!t_has(out, "co|re"));
        ASSERT(!t_has(out, "cl[a]"));
    } TEST_END
    return failures;
}

static int t_buffers(void)
{
    int failures = 0;
    struct zcl_contrib_card_input in;
    static char guard[2048];
    size_t n, i;
    t_fill(&in);
    n = zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, guard, sizeof guard);
    TEST_CASE("short and exact buffers fail closed without overflow") {
        ASSERT(n > 0);
        ASSERT(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, guard,
                                       n + 1) == n);
        ASSERT(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, guard,
                                       n) == 0);
        ASSERT_EQ(guard[0], '\0');
        ASSERT_EQ(zcl_contrib_card_format(NULL, ZCL_CCARD_ASCII, guard,
                                          sizeof guard), 0);
        ASSERT_EQ(zcl_contrib_card_format(&in, (enum zcl_contrib_card_format)9,
                                          guard, sizeof guard), 0);
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, NULL,
                                          64), 0);
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, guard, 0), 0);
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, guard, 1), 0);
        ASSERT_EQ(guard[0], '\0');
        memset(guard, 0xA5, sizeof guard);
        ASSERT_EQ(zcl_contrib_card_format(&in, ZCL_CCARD_ASCII, guard, 64),
                  0);
        ASSERT_EQ(guard[0], '\0');
        ASSERT_EQ((unsigned char)guard[64], 0xA5);
        for (i = 64; i < sizeof guard; i++)
            ASSERT_EQ((unsigned char)guard[i], 0xA5);
    } TEST_END
    return failures;
}

int test_contrib_card(void)
{
    int failures = 0;
    failures += t_ascii_full();
    failures += t_markdown_full();
    failures += t_tiers();
    failures += t_tier_refusals();
    failures += t_handle_fallback();
    failures += t_proof_gating();
    failures += t_url_safety();
    failures += t_san_control();
    failures += t_san_markdown();
    failures += t_san_cells();
    failures += t_buffers();
    {
        extern int contrib_card_cmd_cases(void);
        failures += contrib_card_cmd_cases();
    }
    return failures;
}
