/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: prove the install front door's release-pin judgement — the code
 * that decides whether a stranger's machine installs anything.
 *
 * This judgement used to live twice, in two languages, in two files served at
 * https://z23.sh and executed before anything had been verified. Neither copy
 * was reachable from this test runner, so neither was proved here: the sh
 * half was exercised by a shell harness and the PowerShell half by an
 * in-process selftest nobody on Linux ever ran. It is now one C23 library
 * (platform/modules/install), and every refusal it can make is asserted below, in BOTH
 * directions — the agreeing case resolves to a pin, and each way of breaking
 * agreement refuses.
 *
 * The three assertions that matter most, because getting any of them backwards
 * installs the wrong software or refuses to install the right software:
 *   1. the all-zero pin is a SENTINEL, never a pin;
 *   2. two answered sources that differ REFUSE — never a majority vote;
 *   3. a source that could not be reached is UNREACHABLE, never a dissenting
 *      opinion, so a captive portal cannot veto an install.
 *
 * tools/install/install_selftest.c drives the same decisions through the
 * real z23-bootstrap binary end to end, with real files, a real fork/exec and
 * a real handoff. This group proves the decisions themselves, including the
 * DNS wire cases an end-to-end harness cannot construct.
 */

#define _POSIX_C_SOURCE 200809L
#include "test/test_core.h"

#include "install/front_door.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32) && defined(ZCL_TESTING)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "base/hex.h"
#include "command/release_pindex_crypto.h"
#endif
#if !defined(_WIN32) && defined(ZCL_TESTING)
#include <stdarg.h>
#include "base/safe_alloc.h"
#include "../../../tools/acme/tls_client.h"
/* Real caller; local-only faults, fixed storage, no network or execution. */
static int fetch_fault;
static char fetch_storage[513], fetch_message[256];
static int fetch_diagnostic(FILE *f, const char *fmt, va_list ap)
{ (void)f; return vsnprintf(fetch_message, sizeof fetch_message, fmt, ap); }
static int fetch_error(FILE *f)
{ return fetch_fault == 1 ? (errno = EIO, 1) : ferror(f); }
static int fetch_close(FILE *f)
{ const int rc = fclose(f); return fetch_fault == 2 ? (errno = EIO, EOF) : rc; }
static int fetch_fixture_main(int argc, char **argv);
#define main fetch_fixture_main
#define ferror fetch_error
#define fclose fetch_close
#define vfprintf fetch_diagnostic
#define tls_client_fetch(req, resp) ((void)(req), memset((resp), 0, sizeof *(resp)), false)
#define tls_client_response_free(resp) ((void)(resp))
#undef zcl_malloc
#define zcl_malloc(size, label) ((size) <= sizeof fetch_storage ? fetch_storage : NULL)
#define free(ptr) ((void)(ptr))
#include "../../../tools/install/z23_bootstrap.c"
#include "../../../tools/install/bootstrap_pindex_defaults.c"
#undef main
#undef ferror
#undef fclose
#undef vfprintf
#undef tls_client_fetch
#undef tls_client_response_free
#undef zcl_malloc
#undef free
#endif
#define FD_CHECK(name, expr) do {                     \
    printf("z23_front_door: %s... ", (name));         \
    if (expr) { printf("OK\n"); }                     \
    else { printf("FAIL\n"); failures++; }            \
} while (0)

static const char k_pin_a[] =
    "z23-pin-v1:"
    "1234567812345678123456781234567812345678123456781234567812345678:"
    "abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01";
static const char k_pin_b[] =
    "z23-pin-v1:"
    "fedcba98fedcba98fedcba98fedcba98fedcba98fedcba98fedcba98fedcba98:"
    "abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01";

static bool parses(const char *text)
{
    struct fd_pin pin;
    return fd_pin_parse(text, &pin);
}

/* ── 1. The pin record ──────────────────────────────────────────────────── */
static int case_pin_parse(void)
{
    int failures = 0;
    struct fd_pin pin;
    const unsigned char zero[sizeof pin] = {0};
    static const char text[FD_PIN_MAX] =
        "z23-pin-v1:"
        "1234567812345678123456781234567812345678123456781234567812345678:"
        "abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01";
    static const char manifest[] =
        "1234567812345678123456781234567812345678123456781234567812345678";
    static const char installer[] =
        "abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01";

    FD_CHECK("a well-formed pin parses", fd_pin_parse(k_pin_a, &pin));
    FD_CHECK("the manifest half is carried out",
             memcmp(pin.manifest, manifest, sizeof pin.manifest) == 0);
    FD_CHECK("the installer half is carried out",
             memcmp(pin.installer, installer, sizeof pin.installer) == 0);
    FD_CHECK("the whole record is carried out verbatim",
             memcmp(pin.text, text, sizeof pin.text) == 0);

    /* The input may be the previous result's text: it must be read before
     * the output is reset. The header imposes no non-overlap restriction. */
    FD_CHECK("a pin reparses from its own output text",
             fd_pin_parse(pin.text, &pin));
    FD_CHECK("reparsing preserves every output field",
             memcmp(pin.text, text, sizeof pin.text) == 0 &&
             memcmp(pin.manifest, manifest, sizeof pin.manifest) == 0 &&
             memcmp(pin.installer, installer, sizeof pin.installer) == 0);

    /* THE SENTINEL. If this ever parses, "no release is pinned yet" becomes
     * "the all-zero release is pinned" and the front door installs it. */
    FD_CHECK("the all-zero sentinel is NOT a pin", !parses(FD_PIN_SENTINEL));
    FD_CHECK("the all-zero sentinel is recognised as the sentinel",
             fd_pin_is_sentinel(FD_PIN_SENTINEL));
    FD_CHECK("a real pin is not the sentinel", !fd_pin_is_sentinel(k_pin_a));
    FD_CHECK("out is zeroed when the sentinel is refused",
             !fd_pin_parse(FD_PIN_SENTINEL, &pin) &&
             memcmp(&pin, zero, sizeof pin) == 0);

    static const char *const refused[] = {
        FD_PIN_SENTINEL, NULL, "z23-pin-v1:short:short",
        "z23-pin-v2:"
        "1234567812345678123456781234567812345678123456781234567812345678:"
        "abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01"
    };
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        FD_CHECK("a valid pin seeds the refusal fixture",
                 fd_pin_parse(k_pin_a, &pin));
        memset(&pin, 0xa5, sizeof pin);
        FD_CHECK("refusal clears every poisoned output byte",
                 !fd_pin_parse(refused[i], &pin) &&
                 memcmp(&pin, zero, sizeof pin) == 0);
    }

    FD_CHECK("a short pin does not parse", !parses("z23-pin-v1:short:short"));
    FD_CHECK("a foreign pin version does not parse",
             !parses("z23-pin-v2:"
                     "1234567812345678123456781234567812345678123456781234567812345678:"
                     "abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01"));
    FD_CHECK("a third field does not parse",
             !parses("z23-pin-v1:"
                     "1234567812345678123456781234567812345678123456781234567812345678:"
                     "abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01:x"));
    FD_CHECK("uppercase hex does not parse — one spelling, so two channels "
             "carrying the same pin compare equal",
             !parses("z23-pin-v1:"
                     "1234567812345678123456781234567812345678123456781234567812345678:"
                     "ABCDEF01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01"));
    FD_CHECK("a non-hex digit does not parse",
             !parses("z23-pin-v1:"
                     "g234567812345678123456781234567812345678123456781234567812345678:"
                     "abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01"));
    FD_CHECK("a captive-portal answer does not parse",
             !parses("this-domain-is-parked"));
    FD_CHECK("an empty answer does not parse", !parses(""));
    FD_CHECK("a NULL answer does not parse", !parses(NULL));

    /* A TXT answer and a fetched file both arrive with whitespace on them. */
    char padded[FD_PIN_MAX + 8];
    (void)snprintf(padded, sizeof padded, "  %s \r\n", k_pin_a);
    FD_CHECK("surrounding whitespace is tolerated", parses(padded));
    return failures;
}

/* ── 2. Reading a pin out of a fetched file or a TXT answer ─────────────── */
static int case_pin_from_lines(void)
{
    int failures = 0;
    struct fd_pin pin;
    char blob[1024];

    (void)snprintf(blob, sizeof blob, "%s\n", k_pin_a);
    FD_CHECK("a RELEASE_PIN file yields its pin",
             fd_pin_from_lines(blob, &pin) && strcmp(pin.text, k_pin_a) == 0);

    /* The repository host serving an HTML 404 is the failure this guards:
     * it must read as "nothing is pinned here", not as a dissenting pin. */
    FD_CHECK("an HTML error page yields nothing",
             !fd_pin_from_lines("<html>404</html>\n", &pin));
    (void)snprintf(blob, sizeof blob, "%s\n", FD_PIN_SENTINEL);
    FD_CHECK("a file holding only the unset sentinel yields nothing",
             !fd_pin_from_lines(blob, &pin));
    (void)snprintf(blob, sizeof blob, "# a comment\n\n%s\n", k_pin_a);
    FD_CHECK("the first line that IS a pin wins",
             fd_pin_from_lines(blob, &pin) && strcmp(pin.text, k_pin_a) == 0);
    FD_CHECK("an empty blob yields nothing", !fd_pin_from_lines("", &pin));
    FD_CHECK("a NULL blob yields nothing", !fd_pin_from_lines(NULL, &pin));
    return failures;
}

/* ── 3. The consistency judgement ──────────────────────────────────────── */
static void answered(struct fd_attestation *a, const char *origin,
                     const char *text)
{
    struct fd_pin pin;
    (void)fd_pin_parse(text, &pin);
    fd_attestation_answered(a, origin, &pin);
}

static int case_attestation_oversized(void)
{
    int failures = 0;
    struct fd_attestation a;
    answered(&a, "abcdefghijklmnop", k_pin_a);
    FD_CHECK("oversized answered origin requests shortening to 15",
             !a.answered && a.origin[0] == '\0' && a.pin.text[0] == '\0' &&
             strcmp(a.reason, "shorten-origin-to-15") == 0);
    fd_attestation_unreachable(&a, "repo", "rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr");
    FD_CHECK("oversized unreachable reason retains origin and requests 31",
             !a.answered && strcmp(a.origin, "repo") == 0 &&
             a.pin.text[0] == '\0' &&
             strcmp(a.reason, "shorten-reason-to-31") == 0);
    fd_attestation_unreachable(&a, "abcdefghijklmnop", "fetch-failed");
    FD_CHECK("oversized unreachable origin requests shortening to 15",
             !a.answered && a.origin[0] == '\0' && a.pin.text[0] == '\0' &&
             strcmp(a.reason, "shorten-origin-to-15") == 0);
    return failures;
}

static int case_attestation_controls(void)
{
    int failures = 0;
    struct fd_attestation a;
    const char *origin = "abcdefghijklmno";
    const char *reason = "rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr";

    answered(&a, origin, k_pin_a);
    FD_CHECK("maximum answered origin remains exact",
             a.answered && strcmp(a.origin, origin) == 0 &&
             strcmp(a.pin.text, k_pin_a) == 0 && a.reason[0] == '\0');
    fd_attestation_unreachable(&a, origin, reason);
    FD_CHECK("maximum unreachable origin and reason remain exact",
             !a.answered && strcmp(a.origin, origin) == 0 &&
             strcmp(a.reason, reason) == 0);
    answered(&a, NULL, k_pin_a);
    FD_CHECK("NULL answered origin remains empty",
             a.answered && a.origin[0] == '\0');
    answered(&a, "", k_pin_a);
    FD_CHECK("empty answered origin remains empty",
             a.answered && a.origin[0] == '\0');
    fd_attestation_answered(&a, "repo", NULL);
    const struct fd_pin empty_pin = {0};
    FD_CHECK("NULL pin requests a pin and clears the previous pin",
             !a.answered && strcmp(a.origin, "repo") == 0 &&
             strcmp(a.reason, "supply-pin") == 0 &&
             memcmp(&a.pin, &empty_pin, sizeof a.pin) == 0);
    fd_attestation_unreachable(&a, NULL, NULL);
    FD_CHECK("NULL unreachable fields remain empty",
             !a.answered && a.origin[0] == '\0' && a.reason[0] == '\0');
    fd_attestation_unreachable(&a, "", "");
    FD_CHECK("empty unreachable fields remain empty",
             !a.answered && a.origin[0] == '\0' && a.reason[0] == '\0');
    return failures;
}

static int case_agreement(void)
{
    int failures = 0;
    struct fd_attestation att[3];
    struct fd_agreement got;

    answered(&att[0], "baked", k_pin_a);
    answered(&att[1], "dns", k_pin_a);
    answered(&att[2], "repo", k_pin_a);
    fd_agree(att, 3, &got);
    FD_CHECK("three agreeing sources agree",
             got.verdict == FD_VERDICT_AGREED &&
             strcmp(got.agreed.text, k_pin_a) == 0 && got.answered == 3 &&
             got.unreachable[0] == '\0');

    /* Losing DNS costs one vote. Demanding all three would hand a veto to any
     * resolver that drops TXT — that is the failure this asserts against. */
    fd_attestation_unreachable(&att[1], "dns", "no-resolver");
    fd_agree(att, 3, &got);
    FD_CHECK("two agreeing sources still agree",
             got.verdict == FD_VERDICT_AGREED && got.answered == 2 &&
             strcmp(got.agreed.text, k_pin_a) == 0);
    FD_CHECK("the missing source is named with its reason",
             strcmp(got.unreachable, "dns=no-resolver") == 0);

    /* NEVER a majority vote: 2-against-1 must refuse, because a rollback, a
     * half-finished publish and a compromise all look exactly like this. */
    answered(&att[1], "dns", k_pin_a);
    answered(&att[2], "repo", k_pin_b);
    fd_agree(att, 3, &got);
    FD_CHECK("one dissenting source refuses, it is never outvoted",
             got.verdict == FD_VERDICT_DISAGREE);
    FD_CHECK("the disagreement names both origins",
             strcmp(got.first_origin, "baked") == 0 &&
             strcmp(got.other_origin, "repo") == 0);
    FD_CHECK("the disagreement carries both pins",
             strcmp(got.first_pin, k_pin_a) == 0 &&
             strcmp(got.other_pin, k_pin_b) == 0);

    answered(&att[0], "baked", k_pin_a);
    answered(&att[1], "dns", k_pin_b);
    answered(&att[2], "repo", k_pin_a);
    fd_agree(att, 3, &got);
    FD_CHECK("a dissenting DNS record refuses even with baked+repo agreeing",
             got.verdict == FD_VERDICT_DISAGREE &&
             strcmp(got.other_origin, "dns") == 0);

    /* One source is not corroboration. No silent degradation to one channel. */
    answered(&att[0], "baked", k_pin_a);
    fd_attestation_unreachable(&att[1], "dns", "malformed-answer");
    fd_attestation_unreachable(&att[2], "repo", "fetch-failed");
    fd_agree(att, 3, &got);
    FD_CHECK("one answering source is refused by count",
             got.verdict == FD_VERDICT_NO_QUORUM && got.answered == 1);
    FD_CHECK("every missing source is named, in order, with its reason",
             strcmp(got.unreachable,
                    "dns=malformed-answer, repo=fetch-failed") == 0);

    fd_attestation_unreachable(&att[0], "baked", "no-release-pinned");
    fd_agree(att, 3, &got);
    FD_CHECK("no answering source is refused by count",
             got.verdict == FD_VERDICT_NO_QUORUM && got.answered == 0);
    FD_CHECK("an unpinned script says exactly that",
             strncmp(got.unreachable, "baked=no-release-pinned", 23) == 0);

    /* The sentinel path end to end: a script with nothing pinned into it is a
     * source that did not answer, and dns+repo carry the quorum without it. */
    struct fd_pin sentinel;
    FD_CHECK("the sentinel never becomes an attestation",
             !fd_pin_parse(FD_PIN_SENTINEL, &sentinel));
    fd_attestation_unreachable(&att[0], "baked", "no-release-pinned");
    answered(&att[1], "dns", k_pin_a);
    answered(&att[2], "repo", k_pin_a);
    fd_agree(att, 3, &got);
    FD_CHECK("dns+repo carry a quorum without a baked pin",
             got.verdict == FD_VERDICT_AGREED && got.answered == 2 &&
             strcmp(got.agreed.text, k_pin_a) == 0);
    return failures;
}

static void maximal_missing_sources(struct fd_attestation att[6])
{
    const char *origin = "ooooooooooooooo";
    const char *reason = "rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr";

    answered(&att[0], "baked", k_pin_a);
    answered(&att[1], "dns", k_pin_a);
    for (size_t i = 2; i < 6; i++)
        fd_attestation_unreachable(&att[i], origin, reason);
}

static int case_unreachable_list_bounds(void)
{
    int failures = 0;
    const char *three =
        "ooooooooooooooo=rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr, "
        "ooooooooooooooo=rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr, "
        "ooooooooooooooo=rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr";
    struct fd_attestation att[6];
    struct fd_agreement got;

    maximal_missing_sources(att);

    fd_agree(att + 2, 3, &got);
    FD_CHECK("three maximal missing sources remain exact",
             got.verdict == FD_VERDICT_NO_QUORUM && got.total == 3 &&
             got.answered == 0 && strlen(got.unreachable) == 145 &&
             strcmp(got.unreachable, three) == 0);
    fd_agree(att, 5, &got);
    FD_CHECK("a complete maximal list preserves quorum",
             got.verdict == FD_VERDICT_AGREED && got.answered == 2 &&
             strcmp(got.agreed.text, k_pin_a) == 0 &&
             strcmp(got.unreachable, three) == 0);
    return failures;
}

static int case_unreachable_list_overflow(void)
{
    int failures = 0;
    struct fd_attestation att[6];
    struct fd_agreement got;

    maximal_missing_sources(att);
    fd_agree(att + 2, 4, &got);
    FD_CHECK("four maximal missing sources report list overflow",
             got.verdict == FD_VERDICT_NO_QUORUM && got.total == 4 &&
             got.answered == 0 && got.agreed.text[0] == '\0' &&
             strcmp(got.unreachable,
                    "missing-source list overflow at entry 4; "
                    "buffer 160 bytes; reduce the list") == 0);
    fd_agree(att, 6, &got);
    FD_CHECK("list overflow refuses even with two agreeing answers",
             got.verdict == FD_VERDICT_NO_QUORUM && got.total == 6 &&
             got.answered == 2 && got.agreed.text[0] == '\0' &&
             strcmp(got.unreachable,
                    "missing-source list overflow at entry 6; "
                    "buffer 160 bytes; reduce the list") == 0);
    return failures;
}

/* ── 4. The evidence handed to the second stage ────────────────────────── */
static int attest_arg_boundary(const struct fd_attestation *a, const char *want)
{
    int failures = 0;
    unsigned char guarded[FD_ATTEST_ARG_MAX + 2];
    const size_t n = strlen(want) + 1;
    char *out = (char *)&guarded[1];

    memset(guarded, 0xa5, sizeof guarded);
    FD_CHECK("exact argv capacity preserves the complete argument",
             fd_attest_arg(a, out, n) && memcmp(out, want, n) == 0);
    FD_CHECK("exact argv capacity preserves adjacent canaries",
             guarded[0] == 0xa5 && guarded[n + 1] == 0xa5);
    memset(guarded, 0xa5, sizeof guarded);
    FD_CHECK("one-byte-short argv capacity refuses and clears",
             !fd_attest_arg(a, out, n - 1) && out[0] == '\0');
    FD_CHECK("short argv capacity preserves adjacent canaries",
             guarded[0] == 0xa5 && guarded[n] == 0xa5);
    return failures;
}

static int case_attest_arg_guards(void)
{
    int failures = 0;
    struct fd_attestation a;
    unsigned char guarded[3] = {0xa5, 0xa5, 0xa5};
    const unsigned char want[3] = {0xa5, 0xa5, 0xa5};
    char *out = (char *)&guarded[1];

    fd_attestation_unreachable(&a, "repo", "fetch-failed");
    FD_CHECK("NULL attestation refuses without writing",
             !fd_attest_arg(NULL, out, 1) &&
             memcmp(guarded, want, sizeof guarded) == 0);
    FD_CHECK("NULL argv output refuses",
             !fd_attest_arg(&a, NULL, 1));
    FD_CHECK("zero argv capacity refuses without writing",
             !fd_attest_arg(&a, out, 0) &&
             memcmp(guarded, want, sizeof guarded) == 0);
    return failures;
}

static int case_attest_arg(void)
{
    int failures = 0;
    struct fd_attestation a;
    char arg[FD_ATTEST_ARG_MAX];
    char want[FD_ATTEST_ARG_MAX];

    answered(&a, "dns", k_pin_a);
    (void)snprintf(want, sizeof want, "--attest=dns=%s", k_pin_a);
    FD_CHECK("an answered source is passed through with its pin",
             fd_attest_arg(&a, arg, sizeof arg) && strcmp(arg, want) == 0);
    failures += attest_arg_boundary(&a, want);

    fd_attestation_unreachable(&a, "repo", "fetch-failed");
    FD_CHECK("an unreachable source is declared, with its reason",
             fd_attest_arg(&a, arg, sizeof arg) &&
             strcmp(arg, "--attest-unreachable=repo=fetch-failed") == 0);
    failures += attest_arg_boundary(&a, "--attest-unreachable=repo=fetch-failed");
    failures += case_attest_arg_guards();

    /* A silently truncated attestation would be a lie about the evidence. */
    char tiny[8];
    FD_CHECK("a buffer too small refuses rather than truncating",
             !fd_attest_arg(&a, tiny, sizeof tiny) && tiny[0] == '\0');
    return failures;
}

/* ── 5. The machine ────────────────────────────────────────────────────── */
static bool triple_is(const char *sysname, const char *machine,
                      const char *want)
{
    char got[FD_TRIPLE_MAX];
    fd_platform_triple(sysname, machine, got);
    return strcmp(got, want) == 0;
}

static int case_platform(void)
{
    int failures = 0;
    FD_CHECK("Linux/x86_64 is linux-x86_64",
             triple_is("Linux", "x86_64", "linux-x86_64"));
    FD_CHECK("Linux/amd64 is the same triple",
             triple_is("Linux", "amd64", "linux-x86_64"));
    /* The Mac names itself what build_release.sh names the Mac artifact.
     * These two lines used to assert the opposite, and that assertion was
     * the bug: it froze a triple no publisher produces. */
    FD_CHECK("Darwin/arm64 is darwin-arm64",
             triple_is("Darwin", "arm64", "darwin-arm64"));
    FD_CHECK("a Linux arm box keeps its own spelling, not the Mac's",
             triple_is("Linux", "aarch64", "linux-aarch64"));
    /* An unrecognised machine is named, not guessed at: a wrong guess sends
     * the user to a 404 instead of telling them the truth. */
    FD_CHECK("an unknown kernel passes through verbatim",
             triple_is("SunOS", "sparc64", "SunOS-sparc64"));
    FD_CHECK("an empty uname is still a name we can print",
             triple_is("", "", "unknown-unknown"));

    FD_CHECK("linux-x86_64 is published",
             fd_platform_published("linux-x86_64"));
    FD_CHECK("darwin-arm64 is NOT published — no runtime is built for it",
             !fd_platform_published("darwin-arm64"));
    FD_CHECK("windows-x86_64 is NOT published",
             !fd_platform_published("windows-x86_64"));
    FD_CHECK("a prefix of a published triple is not published",
             !fd_platform_published("linux"));
    FD_CHECK("the empty triple is not published", !fd_platform_published(""));
    FD_CHECK("NULL is not published", !fd_platform_published(NULL));
    /* The refusal must name what we DO publish, and that text must be the
     * same list the membership test uses. */
    FD_CHECK("the published list names linux-x86_64",
             strcmp(fd_platform_published_list(), "linux-x86_64") == 0);
    return failures;
}

/* ── 6. The DNS TXT wire ───────────────────────────────────────────────── */
static size_t put_header(unsigned char *m, uint16_t id, uint16_t flags,
                         uint16_t qd, uint16_t an)
{
    m[0] = (unsigned char)(id >> 8);      m[1] = (unsigned char)id;
    m[2] = (unsigned char)(flags >> 8);   m[3] = (unsigned char)flags;
    m[4] = (unsigned char)(qd >> 8);      m[5] = (unsigned char)qd;
    m[6] = (unsigned char)(an >> 8);      m[7] = (unsigned char)an;
    m[8] = 0; m[9] = 0; m[10] = 0; m[11] = 0;
    return 12;
}

/* "_z23-pin.example" as two wire labels, then QTYPE/QCLASS. */
static size_t put_question(unsigned char *m, size_t at)
{
    static const unsigned char q[] = {
        8, '_','z','2','3','-','p','i','n',
        7, 'e','x','a','m','p','l','e',
        0, 0, 16, 0, 1
    };
    memcpy(m + at, q, sizeof q);
    return at + sizeof q;
}

/* A TXT answer whose owner name is the compression pointer 0xC00C back to the
 * question — the shape every real resolver emits. */
static size_t put_txt_answer(unsigned char *m, size_t at, const char *text)
{
    const size_t n = strlen(text);
    m[at++] = 0xc0; m[at++] = 0x0c;
    m[at++] = 0; m[at++] = 16;   /* TYPE = TXT */
    m[at++] = 0; m[at++] = 1;    /* CLASS = IN */
    m[at++] = 0; m[at++] = 0; m[at++] = 0; m[at++] = 60;  /* TTL */
    const size_t rdlength = n + 1;
    m[at++] = (unsigned char)(rdlength >> 8);
    m[at++] = (unsigned char)rdlength;
    m[at++] = (unsigned char)n;
    memcpy(m + at, text, n);
    return at + n;
}

static int case_dns_query(void)
{
    int failures = 0;
    unsigned char q[FD_DNS_QUERY_MAX];

    const size_t n = fd_dns_txt_query(0x1234, "_z23-pin.example", q, sizeof q);
    FD_CHECK("a TXT question is built", n == 12 + 18 + 4);
    FD_CHECK("the query carries our transaction id",
             n > 2 && q[0] == 0x12 && q[1] == 0x34);
    FD_CHECK("recursion is requested — we are asking a caching resolver",
             n > 3 && q[2] == 0x01 && q[3] == 0x00);
    FD_CHECK("exactly one question is asked",
             n > 5 && q[4] == 0 && q[5] == 1);
    FD_CHECK("the name is length-prefixed labels",
             n > 21 && q[12] == 8 && memcmp(q + 13, "_z23-pin", 8) == 0 &&
             q[21] == 7);
    FD_CHECK("the question ends TXT/IN",
             n >= 4 && q[n - 4] == 0 && q[n - 3] == 16 && q[n - 2] == 0 &&
             q[n - 1] == 1);
    FD_CHECK("a trailing dot is the root label, not an empty one",
             fd_dns_txt_query(1, "_z23-pin.example.", q, sizeof q) == n);
    FD_CHECK("an empty label is refused",
             fd_dns_txt_query(1, "_z23-pin..example", q, sizeof q) == 0);
    FD_CHECK("an empty name is refused",
             fd_dns_txt_query(1, "", q, sizeof q) == 0);
    char toolong[300];
    memset(toolong, 'a', sizeof toolong - 1);
    toolong[sizeof toolong - 1] = '\0';
    FD_CHECK("a name over 253 characters is refused",
             fd_dns_txt_query(1, toolong, q, sizeof q) == 0);
    char label64[80];
    memset(label64, 'a', 64);
    label64[64] = '\0';
    FD_CHECK("a label over 63 characters is refused",
             fd_dns_txt_query(1, label64, q, sizeof q) == 0);
    FD_CHECK("a buffer too small is refused",
             fd_dns_txt_query(1, "_z23-pin.example", q, 8) == 0);
    return failures;
}

static int case_dns_parse(void)
{
    int failures = 0;
    unsigned char m[512];
    struct fd_dns_txt txt;

    size_t at = put_header(m, 0x1234, 0x8180, 1, 1);
    at = put_question(m, at);
    at = put_txt_answer(m, at, k_pin_a);
    FD_CHECK("a normal TXT answer parses",
             fd_dns_txt_parse(m, at, 0x1234, &txt) == FD_DNS_OK &&
             txt.count == 1 && strcmp(txt.s[0], k_pin_a) == 0);

    /* An answer to a question we did not ask is not our answer. This is the
     * only cheap off-path check plain DNS gives us; without it anything that
     * can guess the source port writes our second consistency channel. */
    FD_CHECK("a reply carrying someone else's id is malformed",
             fd_dns_txt_parse(m, at, 0x1235, &txt) == FD_DNS_MALFORMED);

    unsigned char q[512];
    memcpy(q, m, at);
    q[2] = 0x01; q[3] = 0x00;   /* QR cleared: this is a question, not a reply */
    FD_CHECK("a query echoed back at us is malformed",
             fd_dns_txt_parse(q, at, 0x1234, &txt) == FD_DNS_MALFORMED);

    memcpy(q, m, at);
    q[2] = 0x83;                /* TC set */
    FD_CHECK("a truncated answer is reported as truncated, not as a pin",
             fd_dns_txt_parse(q, at, 0x1234, &txt) == FD_DNS_TRUNCATED);

    memcpy(q, m, at);
    q[3] = 0x83;                /* RCODE = NXDOMAIN */
    FD_CHECK("NXDOMAIN is no answer",
             fd_dns_txt_parse(q, at, 0x1234, &txt) == FD_DNS_NO_ANSWER);

    size_t empty = put_header(m, 7, 0x8180, 1, 0);
    empty = put_question(m, empty);
    FD_CHECK("an answer section with no records is no answer",
             fd_dns_txt_parse(m, empty, 7, &txt) == FD_DNS_NO_ANSWER);

    FD_CHECK("a runt datagram is malformed",
             fd_dns_txt_parse(m, 4, 7, &txt) == FD_DNS_MALFORMED);

    /* A compression pointer that points FORWARD or at itself is how a naive
     * parser is made to spin forever on one hostile datagram. */
    at = put_header(m, 9, 0x8180, 1, 1);
    at = put_question(m, at);
    m[at] = 0xc0; m[at + 1] = (unsigned char)at;  /* points at itself */
    m[at + 2] = 0; m[at + 3] = 16; m[at + 4] = 0; m[at + 5] = 1;
    m[at + 6] = 0; m[at + 7] = 0; m[at + 8] = 0; m[at + 9] = 0;
    m[at + 10] = 0; m[at + 11] = 0;
    FD_CHECK("a self-referential compression pointer is malformed",
             fd_dns_txt_parse(m, at + 12, 9, &txt) == FD_DNS_MALFORMED);

    /* RDLENGTH claiming more bytes than the datagram holds. */
    at = put_header(m, 11, 0x8180, 1, 1);
    at = put_question(m, at);
    const size_t rr = at;
    at = put_txt_answer(m, at, k_pin_a);
    m[rr + 10] = 0xff; m[rr + 11] = 0xff;
    FD_CHECK("rdlength past the end of the datagram is malformed",
             fd_dns_txt_parse(m, at, 11, &txt) == FD_DNS_MALFORMED);

    /* A character-string length that runs past its own RDATA. */
    at = put_header(m, 13, 0x8180, 1, 1);
    at = put_question(m, at);
    const size_t rr2 = at;
    at = put_txt_answer(m, at, k_pin_a);
    m[rr2 + 12] = 0xff;
    FD_CHECK("a character-string running past its rdata is malformed",
             fd_dns_txt_parse(m, at, 13, &txt) == FD_DNS_MALFORMED);

    /* Two answers, the pin second: a TXT name commonly carries other records
     * (SPF, verification tokens) and the front door must still find the pin. */
    at = put_header(m, 15, 0x8180, 1, 2);
    at = put_question(m, at);
    at = put_txt_answer(m, at, "v=spf1 -all");
    at = put_txt_answer(m, at, k_pin_a);
    FD_CHECK("every TXT string in the answer is collected",
             fd_dns_txt_parse(m, at, 15, &txt) == FD_DNS_OK && txt.count == 2 &&
             strcmp(txt.s[1], k_pin_a) == 0);
    struct fd_pin found;
    bool picked = false;
    for (size_t i = 0; i < txt.count && !picked; i++)
        picked = fd_pin_parse(txt.s[i], &found);
    FD_CHECK("the pin is picked out of the unrelated records",
             picked && strcmp(found.text, k_pin_a) == 0);

    /* A record type we did not ask about is skipped, not refused: a TXT name
     * behind a CNAME is a legitimate answer. */
    at = put_header(m, 17, 0x8180, 1, 2);
    at = put_question(m, at);
    const size_t cname = at;
    at = put_txt_answer(m, at, k_pin_a);
    m[cname + 3] = 5;   /* TYPE = CNAME */
    at = put_txt_answer(m, at, k_pin_a);
    FD_CHECK("a non-TXT record in the answer section is skipped",
             fd_dns_txt_parse(m, at, 17, &txt) == FD_DNS_OK && txt.count == 1);

    /* The portal case, all the way through: a resolver that answers with
     * something that is not a pin is UNREACHABLE, never a dissenting vote. */
    at = put_header(m, 19, 0x8180, 1, 1);
    at = put_question(m, at);
    at = put_txt_answer(m, at, "this-domain-is-parked");
    struct fd_pin portal;
    FD_CHECK("a captive-portal TXT answer parses on the wire but is no pin",
             fd_dns_txt_parse(m, at, 19, &txt) == FD_DNS_OK &&
             !fd_pin_parse(txt.s[0], &portal));
    return failures;
}

/* ── 8. The stamped shim an install origin serves ───────────────────────────
 *
 * A node stamped as an install origin owns GET / and GET /install.sh. While
 * platform/packaging/install/install.sh still carries the all-zero sentinel,
 * every one of those two answers is a script that refuses before it opens a
 * socket, and it hides the node's own source-build installer behind it. So
 * the boot wiring asks these bytes whether they name anything installable
 * before it arms that tree (boot_https_arm_public_install in
 * engine/composition/src/boot_frontend_services.c). */
static int case_shim_pin(void)
{
    static const char sentinel_shim[] =
        "#!/bin/sh\n"
        "PUBLISHED_PLATFORMS=\" linux-x86_64 \"\n"
        "BOOT_ZERO="
        "0000000000000000000000000000000000000000000000000000000000000000\n"
        "BOOT_LINUX_X86_64=\"$BOOT_ZERO\"\n"
        "curl --max-filesize 33554432 -fsSL \"$ORIGIN/bootstrap/$PLATFORM\"\n"
        "[ \"$WANT\" != \"$BOOT_ZERO\" ] || die \"no Z23 bootstrap is pinned"
        " into this script yet\"\n";
    static const char released_shim[] =
        "#!/bin/sh\n"
        "BOOT_ZERO="
        "0000000000000000000000000000000000000000000000000000000000000000\n"
        "BOOT_LINUX_X86_64=\""
        "9f2c4e6a8b0d1f3574695a8c7e2d4b6f8091a3c5e7d9fb02143658a7c9e0d2f4"
        "\"\n";
    int failures = 0;

    FD_CHECK("the checked-in sentinel shim names no bootstrap",
             !fd_shim_names_a_bootstrap(sentinel_shim));
    FD_CHECK("a release-cut shim names one",
             fd_shim_names_a_bootstrap(released_shim));
    FD_CHECK("the sentinel digest alone is not a name",
             !fd_shim_names_a_bootstrap(
                 "0000000000000000000000000000000000000000"
                 "000000000000000000000000"));
    FD_CHECK("a shim carrying no digest at all names nothing",
             !fd_shim_names_a_bootstrap("#!/bin/sh\necho z23-install\n"));
    FD_CHECK("a 63-character hex run is not a digest",
             !fd_shim_names_a_bootstrap(
                 "BOOT=9f2c4e6a8b0d1f3574695a8c7e2d4b6f"
                 "8091a3c5e7d9fb02143658a7c9e0d2f\n"));
    FD_CHECK("a 65-character hex run is not a digest either",
             !fd_shim_names_a_bootstrap(
                 "BOOT=9f2c4e6a8b0d1f3574695a8c7e2d4b6f"
                 "8091a3c5e7d9fb02143658a7c9e0d2f4a\n"));
    FD_CHECK("uppercase hex is not a digest — one spelling, as with a pin",
             !fd_shim_names_a_bootstrap(
                 "BOOT=\"9F2C4E6A8B0D1F3574695A8C7E2D4B6F"
                 "8091A3C5E7D9FB02143658A7C9E0D2F4\"\n"));
    FD_CHECK("empty text names nothing", !fd_shim_names_a_bootstrap(""));
    FD_CHECK("NULL text names nothing", !fd_shim_names_a_bootstrap(NULL));
    return failures;
}

#if !defined(_WIN32) && defined(ZCL_TESTING)
static int seed_fault, seed_fd;
static bool seed_capture;
static char seed_message[1024];
static void seed_report(const char *operation, const char *path, int error,
                        const char *repair)
{
    (void)snprintf(seed_message, sizeof seed_message,
                   "front door fetch fixture: %s failed: %s: %s; %s\n",
                   operation, path, strerror(error), repair);
    if (!seed_capture) (void)fputs(seed_message, stderr);
}
static size_t seed_write(const void *bytes, size_t len, FILE *f)
{
    if (seed_fault == 3) { errno = ENOSPC; return 2; }
    return fwrite(bytes, 1, len, f);
}
static int seed_close(FILE *f)
{
    const int rc = fclose(f);
    return seed_fault == 4 ? (errno = EIO, EOF) : rc;
}
static bool fetch_seed(const void *bytes, size_t len, char path[PATH_MAX])
{
    path[0] = '\0';
    seed_message[0] = '\0';
    const int fd = seed_fault == 1 ? (errno = ENOSPC, -1)
                                 : test_mkstemp(path, PATH_MAX, "front_door_fetch");
    seed_fd = fd;
    if (fd < 0) {
        seed_report("create", "front_door_fetch temporary-file template", errno,
                    "free fixture storage; check writable temporary directory");
        return false;
    }
    FILE *f = seed_fault == 2 ? (errno = EMFILE, NULL) : fdopen(fd, "wb");
    if (!f) {
        seed_report("fdopen", path, errno, "close excess descriptors");
        (void)close(fd);
        (void)unlink(path);
        return false;
    }
    errno = 0;
    const bool written = seed_write(bytes, len, f) == len;
    const int write_error = errno;
    const int closed = seed_close(f);
    const int close_error = errno;
    if (!written || closed != 0) {
        if (!written) seed_report("short write", path, write_error ? write_error : EIO,
                                  "free fixture storage; check writable temporary directory");
        else seed_report("close", path, close_error, "check writable temporary directory");
        (void)unlink(path);
        return false;
    }
    return true;
}

static int case_seed_failure(int fault)
{
    int failures = 0;
    const char *operations[] = {"", "create failed:", "fdopen failed:", "short write failed:", "close failed:"};
    const char *repairs[] = {"", "free fixture storage", "close excess descriptors",
                            "free fixture storage", "check writable temporary directory"};
    const int errors[] = {0, ENOSPC, EMFILE, ENOSPC, EIO};
    char path[PATH_MAX];
    seed_fault = fault;
    seed_capture = true;
    const bool seeded = fetch_seed("pin", 3, path);
    seed_fault = 0;
    seed_capture = false;
    FD_CHECK(operations[fault], !seeded && strstr(seed_message, operations[fault]) &&
             strstr(seed_message, fault == 1 ? "front_door_fetch temporary-file template" : path) &&
             strstr(seed_message, strerror(errors[fault])) && strstr(seed_message, repairs[fault]));
    if (fault != 1) {
        FD_CHECK("failed seed removes its fixture", path[0] && access(path, F_OK) == -1 && errno == ENOENT);
        FD_CHECK("failed seed closes its descriptor", fcntl(seed_fd, F_GETFD) == -1 && errno == EBADF);
        if (seeded) (void)unlink(path);
    } else FD_CHECK("create fault opens no fixture", path[0] == '\0' && seed_fd == -1);
    return failures;
}

static int case_seed_success(void)
{
    int failures = 0;
    char path[PATH_MAX], bytes[4] = {0};
    const bool seeded = fetch_seed("pin", 3, path);
    FD_CHECK("successful seed has no diagnostic", seeded && seed_message[0] == '\0');
    if (!seeded) return failures;
    FD_CHECK("successful seed closes its descriptor", fcntl(seed_fd, F_GETFD) == -1 && errno == EBADF);
    FILE *f = fopen(path, "rb");
    FD_CHECK("successful seed contains exactly three bytes", f && fread(bytes, 1, sizeof bytes, f) == 3 &&
             memcmp(bytes, "pin", 3) == 0 && !ferror(f));
    if (f) FD_CHECK("successful seed read closes", fclose(f) == 0);
    FD_CHECK("successful seed fixture removed", unlink(path) == 0);
    return failures;
}

static int case_fetch_error(int fault, const char *url)
{
    int failures = 0;
    char *body = (char *)"unchanged";
    size_t len = 99;
    fetch_fault = fault;
    fetch_message[0] = '\0';
    const bool ok = fetch_bounded(url, 64, 0, &body, &len);
    FD_CHECK(fault == 1 ? "prefix plus read EIO refuses" : "close EIO refuses",
             !ok && body == NULL && len == 0 && errno == EIO &&
             strstr(fetch_message, fault == 2 ? "close" : "read") &&
             !memcmp(fetch_storage, "pin", 3));
    return failures;
}

static int case_repo_bytes(bool embedded_nul)
{
    int failures = 0;
    char bytes[sizeof k_pin_a + 6];
    memcpy(bytes, k_pin_a, sizeof k_pin_a);
    memcpy(bytes + sizeof k_pin_a, "broken", 6);
    const size_t len = embedded_nul ? sizeof bytes : sizeof k_pin_a - 1;
    char path[PATH_MAX], url[PATH_MAX + 8];
    const bool seeded = fetch_seed(bytes, len, path);
    FD_CHECK("repository byte fixture created", seeded);
    if (!seeded) return failures;
    (void)snprintf(url, sizeof url, "file://%s", path);
    struct fd_attestation att;
    memset(&att, 0xa5, sizeof att);
    repo_attestation(url, &att);
    if (embedded_nul) {
        FD_CHECK("repository valid pin/NUL/suffix refuses the complete body",
                 !att.answered && strcmp(att.origin, "repo") == 0 &&
                 strcmp(att.reason, "malformed-answer") == 0 && att.pin.text[0] == '\0');
    } else {
        FD_CHECK("repository final pin without newline is answered",
                 att.answered && strcmp(att.origin, "repo") == 0 &&
                 strcmp(att.pin.text, k_pin_a) == 0 && att.reason[0] == '\0');
    }
    FD_CHECK("repository byte fixture removed", unlink(path) == 0);
    return failures;
}
#endif

static int case_fetch_errors(void)
{
    int failures = 0;
#if !defined(_WIN32) && defined(ZCL_TESTING)
    (void)fetch_fixture_main;
    for (int fault = 1; fault <= 4; ++fault) failures += case_seed_failure(fault);
    failures += case_seed_success();
    char path[PATH_MAX], url[PATH_MAX + 8];
    const bool seeded = fetch_seed("pin", 3, path);
    FD_CHECK("local read/close fixture created", seeded);
    if (!seeded) return failures;
    (void)snprintf(url, sizeof url, "file://%s", path);
    g_test_urls = true;
    failures += case_fetch_error(1, url);
    failures += case_fetch_error(2, url);
    fetch_fault = 0;
    failures += case_repo_bytes(true);
    failures += case_repo_bytes(false);
    g_test_urls = false;
    FD_CHECK("local read/close fixture removed", unlink(path) == 0);
#endif
    return failures;
}
static const char k_valid_pindex[] =
    "z23-pindex-v1\n"
    "release=z23-080072adc6\n"
    "seq=42\n"
    "issued=1796700000\n"
    "expires=1799300000\n"
    "mirror=https://z23.sh\n"
    "mirror=https://mirror2.z23.example\n"
    "platform=linux-x86_64:"
    "1111111111111111111111111111111111111111111111111111111111111111:"
    "2222222222222222222222222222222222222222222222222222222222222222:"
    "3333333333333333333333333333333333333333333333333333333333333333\n"
    "platform=darwin-arm64:"
    "4444444444444444444444444444444444444444444444444444444444444444:"
    "5555555555555555555555555555555555555555555555555555555555555555:"
    "6666666666666666666666666666666666666666666666666666666666666666\n"
    "platform=windows-x86_64:"
    "7777777777777777777777777777777777777777777777777777777777777777:"
    "8888888888888888888888888888888888888888888888888888888888888888:"
    "9999999999999999999999999999999999999999999999999999999999999999\n";

static int case_platform_index_format(const struct fd_platform_index *idx)
{
    int failures = 0;
    enum fd_pindex_err err = FD_PINDEX_OK;
    char out[FD_PINDEX_TEXT_MAX];
    size_t written = 0;
    bool formatted = fd_pindex_format(idx, out, sizeof(out), &written, &err);
    FD_CHECK("canonical format round-trips byte-for-byte",
             formatted && err == FD_PINDEX_OK &&
             written == sizeof(k_valid_pindex) - 1u &&
             memcmp(out, k_valid_pindex, written) == 0);
    bool short_refused = !fd_pindex_format(idx, out, 32u, &written, &err);
    FD_CHECK("short buffer refuses formatting",
             short_refused && err == FD_PINDEX_ERR_TOO_LARGE);
    return failures;
}

static int case_platform_index_valid(void)
{
    int failures = 0;
    struct fd_platform_index idx;
    enum fd_pindex_err err = FD_PINDEX_OK;
    bool parsed = fd_pindex_parse(k_valid_pindex, sizeof(k_valid_pindex) - 1u, &idx, &err);
    bool meta_ok = parsed && err == FD_PINDEX_OK &&
                   strcmp(idx.release_id, "z23-080072adc6") == 0 &&
                   idx.seq == 42u && idx.mirror_count == 2u && idx.platform_count == 3u;
    FD_CHECK("multi-platform index parses cleanly", meta_ok);

    const struct fd_platform_entry *win = fd_pindex_find_platform(&idx, "windows-x86_64");
    const struct fd_platform_entry *lin = fd_pindex_find_platform(&idx, "linux-x86_64");
    const struct fd_platform_entry *mac = fd_pindex_find_platform(&idx, "darwin-arm64");
    bool entries_ok = win != NULL && lin != NULL && mac != NULL &&
                      win->manifest_sha256[0] == '7' &&
                      win->installer_sha256[0] == '8' &&
                      win->bootstrap_sha256[0] == '9';
    FD_CHECK("platform lookup resolves linux, darwin, windows and refuses unknown",
             entries_ok && fd_pindex_find_platform(&idx, "freebsd-amd64") == NULL);
    failures += case_platform_index_format(&idx);
    return failures;
}

static int case_platform_index_policy(void)
{
    int failures = 0;
    struct fd_platform_index idx;
    enum fd_pindex_err err = FD_PINDEX_OK;
    bool ok = fd_pindex_parse(k_valid_pindex, sizeof(k_valid_pindex) - 1u, &idx, &err);
    FD_CHECK("policy accepts valid window and monotonic seq",
             ok && fd_pindex_check_policy(&idx, 1796800000u, 42u, &err) &&
             err == FD_PINDEX_OK);
    FD_CHECK("policy refuses expired index",
             ok && !fd_pindex_check_policy(&idx, 1799300001u, 42u, &err) &&
             err == FD_PINDEX_ERR_EXPIRED);
    FD_CHECK("policy refuses rollback seq",
             ok && !fd_pindex_check_policy(&idx, 1796800000u, 43u, &err) &&
             err == FD_PINDEX_ERR_ROLLBACK);
    FD_CHECK("error string table covers all codes",
             strcmp(fd_pindex_err_str(FD_PINDEX_ERR_ROLLBACK), "index-rollback-refused") == 0 &&
             strcmp(fd_pindex_err_str(FD_PINDEX_ERR_EXPIRED), "index-expired") == 0);
    return failures;
}

static int case_platform_index_refusals(void)
{
    int failures = 0;
    static const struct { const char *name; const char *body; enum fd_pindex_err want; } bad[] = {
        { "wrong version refused", "z23-pindex-v2\nrelease=r1\nseq=1\nissued=1\nexpires=2\nmirror=https://z23.sh\nplatform=windows-x86_64:1111111111111111111111111111111111111111111111111111111111111111:2222222222222222222222222222222222222222222222222222222222222222:3333333333333333333333333333333333333333333333333333333333333333\n", FD_PINDEX_ERR_VERSION },
        { "http mirror refused", "z23-pindex-v1\nrelease=r1\nseq=1\nissued=1\nexpires=2\nmirror=http://z23.sh\nplatform=windows-x86_64:1111111111111111111111111111111111111111111111111111111111111111:2222222222222222222222222222222222222222222222222222222222222222:3333333333333333333333333333333333333333333333333333333333333333\n", FD_PINDEX_ERR_BAD_VALUE },
        { "all-zero digest refused", "z23-pindex-v1\nrelease=r1\nseq=1\nissued=1\nexpires=2\nmirror=https://z23.sh\nplatform=windows-x86_64:0000000000000000000000000000000000000000000000000000000000000000:2222222222222222222222222222222222222222222222222222222222222222:3333333333333333333333333333333333333333333333333333333333333333\n", FD_PINDEX_ERR_BAD_VALUE },
        { "duplicate platform refused", "z23-pindex-v1\nrelease=r1\nseq=1\nissued=1\nexpires=2\nmirror=https://z23.sh\nplatform=windows-x86_64:1111111111111111111111111111111111111111111111111111111111111111:2222222222222222222222222222222222222222222222222222222222222222:3333333333333333333333333333333333333333333333333333333333333333\nplatform=windows-x86_64:4444444444444444444444444444444444444444444444444444444444444444:5555555555555555555555555555555555555555555555555555555555555555:6666666666666666666666666666666666666666666666666666666666666666\n", FD_PINDEX_ERR_DUPLICATE },
        { "reversed window refused", "z23-pindex-v1\nrelease=r1\nseq=1\nissued=200\nexpires=200\nmirror=https://z23.sh\nplatform=windows-x86_64:1111111111111111111111111111111111111111111111111111111111111111:2222222222222222222222222222222222222222222222222222222222222222:3333333333333333333333333333333333333333333333333333333333333333\n", FD_PINDEX_ERR_BAD_VALUE },
        { "missing mirrors refused", "z23-pindex-v1\nrelease=r1\nseq=1\nissued=1\nexpires=2\nplatform=windows-x86_64:1111111111111111111111111111111111111111111111111111111111111111:2222222222222222222222222222222222222222222222222222222222222222:3333333333333333333333333333333333333333333333333333333333333333\n", FD_PINDEX_ERR_MISSING },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        struct fd_platform_index tmp;
        enum fd_pindex_err berr = FD_PINDEX_OK;
        FD_CHECK(bad[i].name,
                 !fd_pindex_parse(bad[i].body, strlen(bad[i].body), &tmp, &berr) &&
                 berr == bad[i].want && tmp.platform_count == 0);
    }
    struct fd_platform_index idx;
    enum fd_pindex_err err = FD_PINDEX_OK;
    char with_nul[sizeof(k_valid_pindex)];
    memcpy(with_nul, k_valid_pindex, sizeof(k_valid_pindex));
    with_nul[20] = '\0';
    FD_CHECK("embedded NUL refused",
             !fd_pindex_parse(with_nul, sizeof(k_valid_pindex) - 1u, &idx, &err) &&
             err == FD_PINDEX_ERR_SYNTAX);
    return failures;
}

static void mirror_mock_hash(const uint8_t *data, size_t len,
                             char hex_out[FD_HEX_LEN + 1], void *ctx)
{
    (void)ctx;
    uint64_t lane[4] = {
        0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL,
        0xa4093822299f31d0ULL, 0x082efa98ec4e6c89ULL,
    };
    for (size_t i = 0; i < len; i++) {
        size_t k = i & 3u;
        lane[k] ^= (uint64_t)data[i] + 0x9e3779b97f4a7c15ULL + (uint64_t)i;
        lane[k] *= 0xbf58476d1ce4e5b9ULL;
        lane[k] ^= lane[k] >> 31;
    }
    (void)snprintf(hex_out, FD_HEX_LEN + 1u, "%016llx%016llx%016llx%016llx",
                   (unsigned long long)lane[0], (unsigned long long)lane[1],
                   (unsigned long long)lane[2], (unsigned long long)lane[3]);
}

struct mirror_mock_slot {
    const char *url;
    enum fd_mirror_outcome rc;
    const uint8_t *body;
    size_t body_len;
};

struct mirror_mock_ctx {
    struct mirror_mock_slot slots[2];
    const char *want_rel_path;
};

static enum fd_mirror_outcome mirror_mock_fetch(
    const char *mirror_url, const char *rel_path,
    uint8_t *buf, size_t cap, size_t *out_len, void *ctx)
{
    const struct mirror_mock_ctx *m = (const struct mirror_mock_ctx *)ctx;
    if (!m || !rel_path || strcmp(rel_path, m->want_rel_path) != 0)
        return FD_MIRROR_UNREACHABLE;
    for (size_t i = 0; i < 2u; i++) {
        if (strcmp(mirror_url, m->slots[i].url) != 0)
            continue;
        if (m->slots[i].rc != FD_MIRROR_OK)
            return m->slots[i].rc;
        if (m->slots[i].body_len > cap)
            return FD_MIRROR_TOO_LARGE;
        memcpy(buf, m->slots[i].body, m->slots[i].body_len);
        *out_len = m->slots[i].body_len;
        return FD_MIRROR_OK;
    }
    return FD_MIRROR_UNREACHABLE;
}

static int case_mirror_failover_primary_and_tamper(const struct fd_platform_index *idx)
{
    int failures = 0;
    const uint8_t good[] = "z23-win64-bootstrap-image-v1";
    const uint8_t bad[] = "tampered-longer-bootstrap-payload-bytes-0123456789";
    char want_hex[FD_HEX_LEN + 1];
    mirror_mock_hash(good, sizeof(good) - 1u, want_hex, NULL);

    struct mirror_mock_ctx down_ctx = {
        .slots = {
            { "https://z23.sh", FD_MIRROR_UNREACHABLE, NULL, 0 },
            { "https://mirror2.z23.example", FD_MIRROR_OK, good, sizeof(good) - 1u },
        },
        .want_rel_path = "bootstrap/windows-x86_64",
    };
    uint8_t buf[64];
    struct fd_mirror_result res;
    bool ok = fd_pindex_mirror_fetch(idx, 0u, "bootstrap/windows-x86_64", want_hex,
                                     mirror_mock_fetch, &down_ctx,
                                     mirror_mock_hash, NULL, buf, sizeof(buf), &res);
    bool down_ok = ok && res.accepted && res.chosen_mirror == 1u &&
                   res.attempts_count == 2u &&
                   res.attempts[0].outcome == FD_MIRROR_UNREACHABLE &&
                   res.attempts[1].outcome == FD_MIRROR_OK &&
                   res.body_len == sizeof(good) - 1u &&
                   memcmp(buf, good, res.body_len) == 0;
    FD_CHECK("unavailable primary mirror fails over to healthy secondary", down_ok);

    struct mirror_mock_ctx tamper_ctx = {
        .slots = {
            { "https://z23.sh", FD_MIRROR_OK, bad, sizeof(bad) - 1u },
            { "https://mirror2.z23.example", FD_MIRROR_OK, good, sizeof(good) - 1u },
        },
        .want_rel_path = "bootstrap/windows-x86_64",
    };
    memset(buf, 0xaa, sizeof(buf));
    ok = fd_pindex_mirror_fetch(idx, 0u, "bootstrap/windows-x86_64", want_hex,
                                mirror_mock_fetch, &tamper_ctx,
                                mirror_mock_hash, NULL, buf, sizeof(buf), &res);
    bool tamper_ok = ok && res.accepted && res.chosen_mirror == 1u &&
                     res.attempts_count == 2u &&
                     res.attempts[0].outcome == FD_MIRROR_DIGEST_MISMATCH &&
                     res.attempts[1].outcome == FD_MIRROR_OK &&
                     memcmp(buf, good, res.body_len) == 0 &&
                     buf[res.body_len] == 0u;
    FD_CHECK("tampered primary is rejected and cleared before secondary succeeds", tamper_ok);
    return failures;
}

static int case_mirror_failover_refusals(const struct fd_platform_index *idx)
{
    int failures = 0;
    const uint8_t good[] = "z23-win64-bootstrap-image-v1";
    const uint8_t bad[] = "wrong-bytes";
    char want_hex[FD_HEX_LEN + 1];
    mirror_mock_hash(good, sizeof(good) - 1u, want_hex, NULL);

    struct mirror_mock_ctx fail_ctx = {
        .slots = {
            { "https://z23.sh", FD_MIRROR_TOO_LARGE, NULL, 0 },
            { "https://mirror2.z23.example", FD_MIRROR_OK, bad, sizeof(bad) - 1u },
        },
        .want_rel_path = "bootstrap/windows-x86_64",
    };
    uint8_t buf[64];
    memset(buf, 0x55, sizeof(buf));
    struct fd_mirror_result res;
    bool ok = fd_pindex_mirror_fetch(idx, 0u, "bootstrap/windows-x86_64", want_hex,
                                     mirror_mock_fetch, &fail_ctx,
                                     mirror_mock_hash, NULL, buf, sizeof(buf), &res);
    bool zeroed = true;
    for (size_t i = 0; i < sizeof(buf); i++) {
        if (buf[i] != 0u)
            zeroed = false;
    }
    FD_CHECK("all mirrors failing refuses cleanly and zeroes buffer",
             !ok && !res.accepted && res.attempts_count == 2u &&
             res.attempts[0].outcome == FD_MIRROR_TOO_LARGE &&
             res.attempts[1].outcome == FD_MIRROR_DIGEST_MISMATCH && zeroed);

    static const char zero_hex[FD_HEX_LEN + 1] =
        "0000000000000000000000000000000000000000000000000000000000000000";
    FD_CHECK("all-zero expected digest is refused before any fetch",
             !fd_pindex_mirror_fetch(idx, 0u, "bootstrap/windows-x86_64", zero_hex,
                                      mirror_mock_fetch, &fail_ctx,
                                      mirror_mock_hash, NULL, buf, sizeof(buf), &res) &&
             res.attempts_count == 0u);
    return failures;
}

static uint64_t mirror_find_flipped_seed(const struct fd_platform_index *idx)
{
    size_t order[FD_PINDEX_MAX_MIRRORS];
    for (uint64_t s = 1u; s < 64u; s++) {
        size_t n = fd_pindex_mirror_order(idx, s, order);
        if (n == 2u && order[0] == 1u && order[1] == 0u)
            return s;
    }
    return 0u;
}

static int case_mirror_failover_interchangeable(const struct fd_platform_index *idx)
{
    int failures = 0;
    const uint8_t good[] = "z23-win64-bootstrap-image-v1";
    char want_hex[FD_HEX_LEN + 1];
    mirror_mock_hash(good, sizeof(good) - 1u, want_hex, NULL);

    uint64_t seed_b = mirror_find_flipped_seed(idx);
    FD_CHECK("deterministic seed shuffle selects alternate primary mirror",
             seed_b != 0u);

    struct mirror_mock_ctx both_ctx = {
        .slots = {
            { "https://z23.sh", FD_MIRROR_OK, good, sizeof(good) - 1u },
            { "https://mirror2.z23.example", FD_MIRROR_OK, good, sizeof(good) - 1u },
        },
        .want_rel_path = "bootstrap/windows-x86_64",
    };
    uint8_t buf_a[64], buf_b[64];
    struct fd_mirror_result res_a, res_b;
    bool ok_a = fd_pindex_mirror_fetch(idx, 0u, "bootstrap/windows-x86_64", want_hex,
                                       mirror_mock_fetch, &both_ctx,
                                       mirror_mock_hash, NULL, buf_a, sizeof(buf_a), &res_a);
    bool ok_b = fd_pindex_mirror_fetch(idx, seed_b, "bootstrap/windows-x86_64", want_hex,
                                       mirror_mock_fetch, &both_ctx,
                                       mirror_mock_hash, NULL, buf_b, sizeof(buf_b), &res_b);
    bool mirrors_differ = ok_a && ok_b && res_a.accepted && res_b.accepted &&
                          res_a.chosen_mirror == 0u && res_b.chosen_mirror == 1u;
    bool bytes_match = res_a.attempts_count == 1u && res_b.attempts_count == 1u &&
                       res_a.body_len == res_b.body_len &&
                       memcmp(buf_a, buf_b, res_a.body_len) == 0;
    FD_CHECK("unrelated mirrors produce byte-identical accepted artifacts",
             mirrors_differ && bytes_match);
    return failures;
}

static const char k_test_pins_1of2[] =
    "# Z23 release owner pins (1 of 2)\n"
    "require-pq\n"
    "zrs1 0e4c79cc11c6959c2a302d39aaf66f48dc0d822b9de1e318f12de2ebb565228e 0 "
    "19a3f047a12cbfc06bff585593d046b472fd35f3a6fec2867d3472a31655d6ab\n"
    "zrs1 81fac4cc413782d9dfb7f157d6ec31d3658c233dd5c5d6c3ebd3f42de2078811 0 "
    "abd437128286d0740a869089657dd0b18c4fd83cbc680eac783245df41d072ae\n";

static const char k_test_pins_2of2[] =
    "threshold 2\n"
    "zrs1 0e4c79cc11c6959c2a302d39aaf66f48dc0d822b9de1e318f12de2ebb565228e 0 "
    "19a3f047a12cbfc06bff585593d046b472fd35f3a6fec2867d3472a31655d6ab\n"
    "zrs1 81fac4cc413782d9dfb7f157d6ec31d3658c233dd5c5d6c3ebd3f42de2078811 0 "
    "abd437128286d0740a869089657dd0b18c4fd83cbc680eac783245df41d072ae\n";

static bool pauth_mock_ed_verify(const char *domain, const uint8_t *msg, size_t msg_len,
                                 const uint8_t pk[FD_PINDEX_ED_PK_LEN],
                                 const uint8_t sig[FD_PINDEX_ED_SIG_LEN], void *ctx)
{
    (void)ctx;
    if (!domain || strcmp(domain, FD_PINDEX_SIG_DOMAIN) != 0 || msg_len == 0)
        return false;
    return sig[0] == (uint8_t)(pk[0] ^ msg[0]) && sig[1] == (uint8_t)(msg_len & 0xffu);
}

static bool pauth_mock_pq_verify(const char *domain, const uint8_t *msg, size_t msg_len,
                                 const uint8_t pk[FD_PINDEX_PQ_PK_LEN],
                                 const uint8_t sig[FD_PINDEX_PQ_SIG_LEN], void *ctx)
{
    (void)ctx;
    if (!domain || strcmp(domain, FD_PINDEX_SIG_DOMAIN) != 0 || msg_len == 0)
        return false;
    return sig[0] == (uint8_t)(pk[0] ^ msg[msg_len - 1u]) &&
           sig[FD_PINDEX_PQ_SIG_LEN - 1u] == (uint8_t)(pk[31] ^ 0xa5u);
}

static void pauth_make_valid_sig(const struct fd_pindex_pin_pair *pair,
                                 const char *msg, size_t msg_len,
                                 struct fd_pindex_sig *out)
{
    memset(out, 0, sizeof(*out));
    memcpy(out->ed_pk, pair->ed_pk, FD_PINDEX_ED_PK_LEN);
    memcpy(out->pq_pk, pair->pq_pk, FD_PINDEX_PQ_PK_LEN);
    out->ed_sig[0] = (uint8_t)(pair->ed_pk[0] ^ (uint8_t)msg[0]);
    out->ed_sig[1] = (uint8_t)(msg_len & 0xffu);
    out->ed_sig[63] = 0x11u;
    out->pq_sig[0] = (uint8_t)(pair->pq_pk[0] ^ (uint8_t)msg[msg_len - 1u]);
    out->pq_sig[FD_PINDEX_PQ_SIG_LEN - 1u] = (uint8_t)(pair->pq_pk[31] ^ 0xa5u);
}

static int case_pindex_pins_parse(void)
{
    int failures = 0;
    struct fd_pindex_pin_set p1, p2, bad_p;
    enum fd_pindex_auth_err err = FD_PINDEX_AUTH_OK;
    bool ok1 = fd_pindex_pins_parse(k_test_pins_1of2, sizeof(k_test_pins_1of2) - 1u, &p1, &err);
    FD_CHECK("1-of-2 zrs1 pin file parses with require_pq and threshold 1",
             ok1 && err == FD_PINDEX_AUTH_OK && p1.pair_count == 2u &&
             p1.threshold == 1u && p1.require_pq);
    bool ok2 = fd_pindex_pins_parse(k_test_pins_2of2, sizeof(k_test_pins_2of2) - 1u, &p2, &err);
    FD_CHECK("2-of-2 threshold zrs1 pin file parses cleanly",
             ok2 && err == FD_PINDEX_AUTH_OK && p2.pair_count == 2u && p2.threshold == 2u);

    static const char bare_ed[] =
        "0e4c79cc11c6959c2a302d39aaf66f48dc0d822b9de1e318f12de2ebb565228e\n";
    FD_CHECK("bare non-PQ key line is refused",
             !fd_pindex_pins_parse(bare_ed, sizeof(bare_ed) - 1u, &bad_p, &err) &&
             err == FD_PINDEX_AUTH_SYNTAX);
    static const char over_t[] =
        "threshold 3\n"
        "zrs1 0e4c79cc11c6959c2a302d39aaf66f48dc0d822b9de1e318f12de2ebb565228e 0 "
        "19a3f047a12cbfc06bff585593d046b472fd35f3a6fec2867d3472a31655d6ab\n";
    FD_CHECK("threshold exceeding pair count is refused",
             !fd_pindex_pins_parse(over_t, sizeof(over_t) - 1u, &bad_p, &err) &&
             err == FD_PINDEX_AUTH_BAD_THRESHOLD);
    return failures;
}

static int case_pindex_sig_parse(void)
{
    int failures = 0;
    enum fd_pindex_auth_err err = FD_PINDEX_AUTH_OK;
    static char sig_text[FD_PINDEX_SIG_TEXT_MAX];
    size_t off = (size_t)snprintf(
        sig_text, sizeof(sig_text),
        "z23-pindex-sig-v1\nparam=0\n"
        "ed_pk=0e4c79cc11c6959c2a302d39aaf66f48dc0d822b9de1e318f12de2ebb565228e\n"
        "pq_pk=19a3f047a12cbfc06bff585593d046b472fd35f3a6fec2867d3472a31655d6ab\n"
        "ed_sig=");
    memset(sig_text + off, 'a', FD_PINDEX_ED_SIG_LEN * 2u);
    off += FD_PINDEX_ED_SIG_LEN * 2u;
    memcpy(sig_text + off, "\npq_sig=", 8u);
    off += 8u;
    memset(sig_text + off, 'b', FD_PINDEX_PQ_SIG_LEN * 2u);
    off += FD_PINDEX_PQ_SIG_LEN * 2u;
    sig_text[off++] = '\n';
    sig_text[off] = '\0';

    struct fd_pindex_sig parsed_sig;
    bool sig_ok = fd_pindex_sig_parse(sig_text, off, &parsed_sig, &err);
    FD_CHECK("detached z23-pindex-sig-v1 parses full 7856-byte SLH-DSA sig",
             sig_ok && err == FD_PINDEX_AUTH_OK && parsed_sig.ed_pk[0] == 0x0eu &&
             parsed_sig.pq_sig[0] == 0xbbu &&
             parsed_sig.pq_sig[FD_PINDEX_PQ_SIG_LEN - 1u] == 0xbbu);
    sig_text[0] = 'x';
    FD_CHECK("wrong signature version is refused",
             !fd_pindex_sig_parse(sig_text, off, &parsed_sig, &err) &&
             err == FD_PINDEX_AUTH_VERSION);

    static const char empty_line_sig[] = "z23-pindex-sig-v1\n\nparam=0\n";
    FD_CHECK("empty line in signature envelope sets syntax error",
             !fd_pindex_sig_parse(empty_line_sig, sizeof(empty_line_sig) - 1u,
                                  &parsed_sig, &err) &&
             err == FD_PINDEX_AUTH_SYNTAX);
    return failures;
}

static int case_pindex_pins_and_sig_parse(void)
{
    return case_pindex_pins_parse() + case_pindex_sig_parse();
}

static int case_pindex_authority_verify(void)
{
    int failures = 0;
    struct fd_pindex_pin_set p1, p2;
    enum fd_pindex_auth_err err = FD_PINDEX_AUTH_OK;
    bool ok = fd_pindex_pins_parse(k_test_pins_1of2, sizeof(k_test_pins_1of2) - 1u, &p1, &err) &&
              fd_pindex_pins_parse(k_test_pins_2of2, sizeof(k_test_pins_2of2) - 1u, &p2, &err);
    FD_CHECK("authority pin fixtures ready", ok);
    if (!ok)
        return failures;

    const size_t ilen = sizeof(k_valid_pindex) - 1u;
    struct fd_pindex_sig sigs[2];
    pauth_make_valid_sig(&p1.pairs[0], k_valid_pindex, ilen, &sigs[0]);
    pauth_make_valid_sig(&p1.pairs[1], k_valid_pindex, ilen, &sigs[1]);

    struct fd_platform_index out_idx;
    size_t matched = 0;
    bool v1 = fd_pindex_verify_authority(k_valid_pindex, ilen, &p1, &sigs[0], 1u,
                                         pauth_mock_ed_verify, NULL,
                                         pauth_mock_pq_verify, NULL,
                                         &out_idx, &matched, &err);
    FD_CHECK("1-of-2 PQ-hybrid authority accepts single pinned pair",
             v1 && err == FD_PINDEX_AUTH_OK && matched == 1u && out_idx.seq == 42u);

    bool v2 = fd_pindex_verify_authority(k_valid_pindex, ilen, &p2, sigs, 2u,
                                         pauth_mock_ed_verify, NULL,
                                         pauth_mock_pq_verify, NULL,
                                         &out_idx, &matched, &err);
    FD_CHECK("2-of-2 PQ-hybrid authority accepts two distinct pinned pairs",
             v2 && err == FD_PINDEX_AUTH_OK && matched == 2u);

    bool v_short = !fd_pindex_verify_authority(k_valid_pindex, ilen, &p2, &sigs[0], 1u,
                                               pauth_mock_ed_verify, NULL,
                                               pauth_mock_pq_verify, NULL,
                                               &out_idx, &matched, &err);
    FD_CHECK("2-of-2 authority refuses single signer as threshold-not-met",
             v_short && err == FD_PINDEX_AUTH_THRESHOLD_NOT_MET);

    struct fd_pindex_sig dup[2] = { sigs[0], sigs[0] };
    bool v_dup = !fd_pindex_verify_authority(k_valid_pindex, ilen, &p2, dup, 2u,
                                             pauth_mock_ed_verify, NULL,
                                             pauth_mock_pq_verify, NULL,
                                             &out_idx, &matched, &err);
    FD_CHECK("duplicate cosigner cannot satisfy threshold 2",
             v_dup && err == FD_PINDEX_AUTH_DUPLICATE_SIGNER);
    return failures;
}

static int case_pindex_authority_refusals(void)
{
    int failures = 0;
    struct fd_pindex_pin_set p1;
    enum fd_pindex_auth_err err = FD_PINDEX_AUTH_OK;
    if (!fd_pindex_pins_parse(k_test_pins_1of2, sizeof(k_test_pins_1of2) - 1u, &p1, &err))
        return 1;

    const size_t ilen = sizeof(k_valid_pindex) - 1u;
    struct fd_pindex_sig sig;
    pauth_make_valid_sig(&p1.pairs[0], k_valid_pindex, ilen, &sig);

    struct fd_pindex_sig bad_ed = sig;
    bad_ed.ed_sig[0] ^= 0xffu;
    FD_CHECK("bad Ed25519 signature refused under AND rule",
             !fd_pindex_verify_authority(k_valid_pindex, ilen, &p1, &bad_ed, 1u,
                                         pauth_mock_ed_verify, NULL,
                                         pauth_mock_pq_verify, NULL, NULL, NULL, &err) &&
             err == FD_PINDEX_AUTH_BAD_ED_SIG);

    struct fd_pindex_sig bad_pq = sig;
    bad_pq.pq_sig[0] ^= 0xffu;
    FD_CHECK("bad SLH-DSA signature refused under AND rule",
             !fd_pindex_verify_authority(k_valid_pindex, ilen, &p1, &bad_pq, 1u,
                                         pauth_mock_ed_verify, NULL,
                                         pauth_mock_pq_verify, NULL, NULL, NULL, &err) &&
             err == FD_PINDEX_AUTH_BAD_PQ_SIG);

    struct fd_pindex_sig unpinned = sig;
    unpinned.pq_pk[0] ^= 0x01u;
    FD_CHECK("unpinned key pair refused before signature acceptance",
             !fd_pindex_verify_authority(k_valid_pindex, ilen, &p1, &unpinned, 1u,
                                         pauth_mock_ed_verify, NULL,
                                         pauth_mock_pq_verify, NULL, NULL, NULL, &err) &&
             err == FD_PINDEX_AUTH_UNPINNED);

    static const char non_canon[] =
        "z23-pindex-v1\nseq=42\nrelease=z23-080072adc6\nissued=1796700000\nexpires=1799300000\n"
        "mirror=https://z23.sh\nplatform=windows-x86_64:"
        "7777777777777777777777777777777777777777777777777777777777777777:"
        "8888888888888888888888888888888888888888888888888888888888888888:"
        "9999999999999999999999999999999999999999999999999999999999999999\n";
    FD_CHECK("non-canonical field ordering in index is refused",
             !fd_pindex_verify_authority(non_canon, sizeof(non_canon) - 1u, &p1, &sig, 1u,
                                         pauth_mock_ed_verify, NULL,
                                         pauth_mock_pq_verify, NULL, NULL, NULL, &err) &&
             err == FD_PINDEX_AUTH_NON_CANONICAL);

    FD_CHECK("authority error strings map cleanly",
             strcmp(fd_pindex_auth_err_str(FD_PINDEX_AUTH_BAD_PQ_SIG),
                    "bad-slhdsa-signature") == 0);
    return failures;
}

static int case_platform_index(void)
{
    int failures = 0;
    failures += case_platform_index_valid();
    failures += case_platform_index_policy();
    failures += case_platform_index_refusals();
    failures += case_pindex_pins_and_sig_parse();
    failures += case_pindex_authority_verify();
    failures += case_pindex_authority_refusals();
    struct fd_platform_index idx;
    enum fd_pindex_err err = FD_PINDEX_OK;
    if (fd_pindex_parse(k_valid_pindex, sizeof(k_valid_pindex) - 1u, &idx, &err)) {
        failures += case_mirror_failover_primary_and_tamper(&idx);
        failures += case_mirror_failover_refusals(&idx);
        failures += case_mirror_failover_interchangeable(&idx);
    }
    return failures;
}

#if !defined(_WIN32) && defined(ZCL_TESTING)
static const char k_fdd_manifest[] =
    "1111111111111111111111111111111111111111111111111111111111111111";
static const char k_fdd_installer[] =
    "2222222222222222222222222222222222222222222222222222222222222222";
static const char k_fdd_bootstrap[] =
    "3333333333333333333333333333333333333333333333333333333333333333";
static char g_fdd_root[PATH_MAX];
static char g_fdd_index[FD_PINDEX_TEXT_MAX];
static char g_fdd_sig0[FD_PINDEX_SIG_TEXT_MAX];
static char g_fdd_sig1[FD_PINDEX_SIG_TEXT_MAX];
static char g_fdd_bad[FD_PINDEX_SIG_TEXT_MAX];
static char g_fdd_pins1[700];
static char g_fdd_pins2[1400];
static size_t g_fdd_index_len;
static size_t g_fdd_sig0_len;
static size_t g_fdd_sig1_len;
static uint16_t g_fdd_port;
static pid_t g_fdd_server;

struct fdd_cap {
    int rc;
    char out[2048];
    char err[4096];
};

static bool fdd_write(const char *name, const void *data, size_t n)
{
    char path[700];
    FILE *f;
    if ((size_t)snprintf(path, sizeof path, "%s/%s", g_fdd_root, name) >= sizeof path)
        return false;
    f = fopen(path, "wb");
    if (f == NULL)
        return false;
    if (fwrite(data, 1, n, f) != n) {
        fclose(f);
        return false;
    }
    return fclose(f) == 0;
}

static void fdd_unlink(const char *name)
{
    char path[700];
    if ((size_t)snprintf(path, sizeof path, "%s/%s", g_fdd_root, name) < sizeof path)
        (void)unlink(path);
}

static bool fdd_slurp(const char *name, char *buf, size_t cap)
{
    char path[700];
    FILE *f;
    size_t n;
    if ((size_t)snprintf(path, sizeof path, "%s/%s", g_fdd_root, name) >= sizeof path)
        return false;
    f = fopen(path, "rb");
    if (f == NULL)
        return false;
    n = fread(buf, 1, cap - 1u, f);
    fclose(f);
    buf[n] = '\0';
    return true;
}

static bool fdd_write_all(int fd, const void *data, size_t n)
{
    const char *p = data;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return false;
        off += (size_t)w;
    }
    return true;
}

static bool fdd_send_file(int fd, const char *name)
{
    char path[700];
    char body[FD_PINDEX_SIG_TEXT_MAX];
    FILE *f;
    size_t n;
    char hdr[160];
    int h;
    if ((size_t)snprintf(path, sizeof path, "%s/%s", g_fdd_root, name) >= sizeof path)
        return false;
    f = fopen(path, "rb");
    if (f == NULL)
        return false;
    n = fread(body, 1, sizeof body, f);
    fclose(f);
    if (n == sizeof body)
        return false;
    h = snprintf(hdr, sizeof hdr,
                 "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n"
                 "Connection: close\r\n\r\n", n);
    if (h < 0 || (size_t)h >= sizeof hdr)
        return false;
    return fdd_write_all(fd, hdr, (size_t)h) && fdd_write_all(fd, body, n);
}

static bool fdd_send_404(int fd)
{
    static const char msg[] =
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
        "Connection: close\r\n\r\n";
    return fdd_write_all(fd, msg, sizeof msg - 1u);
}

static void fdd_log_path(const char *path)
{
    char file[700];
    FILE *f;
    if ((size_t)snprintf(file, sizeof file, "%s/requests.log", g_fdd_root) >= sizeof file)
        return;
    f = fopen(file, "ab");
    if (f == NULL)
        return;
    fprintf(f, "%s\n", path);
    fclose(f);
}

static void fdd_serve_client(int fd)
{
    char req[2048];
    size_t n = 0;
    char *sp;
    char path[256];
    size_t plen;
    while (n + 1u < sizeof req) {
        ssize_t r = read(fd, req + n, sizeof req - 1u - n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        n += (size_t)r;
        req[n] = '\0';
        if (strstr(req, "\r\n\r\n") != NULL)
            break;
    }
    req[n] = '\0';
    if (strncmp(req, "GET ", 4) != 0) {
        (void)fdd_send_404(fd);
        return;
    }
    sp = strchr(req + 4, ' ');
    if (sp == NULL) {
        (void)fdd_send_404(fd);
        return;
    }
    plen = (size_t)(sp - (req + 4));
    if (plen == 0 || plen >= sizeof path) {
        (void)fdd_send_404(fd);
        return;
    }
    memcpy(path, req + 4, plen);
    path[plen] = '\0';
    fdd_log_path(path);
    if (strcmp(path, "/release/z23-pindex-v1") == 0) {
        if (!fdd_send_file(fd, "index"))
            (void)fdd_send_404(fd);
        return;
    }
    if (strcmp(path, "/release/z23-pindex-v1.sig") == 0) {
        if (!fdd_send_file(fd, "sig"))
            (void)fdd_send_404(fd);
        return;
    }
    (void)fdd_send_404(fd);
}

static void fdd_server_loop(int lfd)
{
    for (;;) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        fdd_serve_client(c);
        close(c);
    }
}

static int fdd_listen(uint16_t *port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    struct sockaddr_in addr;
    socklen_t sl = sizeof addr;
    if (fd < 0)
        return -1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0x7f000001);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0 ||
        listen(fd, 16) != 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &sl) != 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(addr.sin_port);
    return fd;
}

static void fdd_read_pipe(int fd, char *buf, size_t cap)
{
    size_t n = 0;
    while (n + 1u < cap) {
        ssize_t r = read(fd, buf + n, cap - 1u - n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        n += (size_t)r;
    }
    buf[n] = '\0';
}

static int fdd_wait_pid(pid_t pid, int *status)
{
    int waited = 0;
    for (;;) {
        pid_t got = waitpid(pid, status, WNOHANG);
        if (got == pid)
            return 0;
        if (got < 0 && errno != EINTR)
            return -1;
        if (waited >= 120000) {
            kill(pid, SIGKILL);
            (void)waitpid(pid, status, 0);
            return -1;
        }
        struct timespec pause = { .tv_sec = 0, .tv_nsec = 20000000L };
        (void)nanosleep(&pause, NULL);
        waited += 20;
    }
}

static int fdd_exec(const char *bin, char *const envp[], struct fdd_cap *cap)
{
    int outp[2];
    int errp[2];
    pid_t pid;
    int status = 0;
    char *argv[3];
    memset(cap, 0, sizeof *cap);
    if (pipe(outp) != 0 || pipe(errp) != 0)
        return -1;
    pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        (void)dup2(outp[1], STDOUT_FILENO);
        (void)dup2(errp[1], STDERR_FILENO);
        close(outp[0]);
        close(outp[1]);
        close(errp[0]);
        close(errp[1]);
        argv[0] = (char *)bin;
        argv[1] = (char *)"--print-pin";
        argv[2] = NULL;
        execve(bin, argv, envp);
        _exit(127);
    }
    close(outp[1]);
    close(errp[1]);
    fdd_read_pipe(outp[0], cap->out, sizeof cap->out);
    fdd_read_pipe(errp[0], cap->err, sizeof cap->err);
    close(outp[0]);
    close(errp[0]);
    if (fdd_wait_pid(pid, &status) != 0) {
        cap->rc = -1;
        return -1;
    }
    cap->rc = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return 0;
}

struct fdd_env {
    char origin[80];
    char pins[700];
    char now[64];
    char seq[64];
    char *v[10];
};

static void fdd_env_begin(struct fdd_env *e)
{
    memset(e, 0, sizeof *e);
    (void)snprintf(e->origin, sizeof e->origin,
                   "Z23_INSTALL_TEST_ORIGIN=http://127.0.0.1:%u", g_fdd_port);
    e->v[0] = e->origin;
    e->v[1] = (char *)"Z23_INSTALL_TEST_UNAME_S=Linux";
    e->v[2] = (char *)"Z23_INSTALL_TEST_UNAME_M=x86_64";
    e->v[3] = (char *)"TMPDIR=/tmp";
    e->v[4] = (char *)"PATH=/usr/bin:/bin";
    e->v[5] = NULL;
}

static void fdd_env_push(struct fdd_env *e, char *slot)
{
    size_t n = 0;
    while (e->v[n] != NULL)
        n++;
    e->v[n] = slot;
    e->v[n + 1u] = NULL;
}

static void fdd_env_now(struct fdd_env *e, unsigned long long now)
{
    (void)snprintf(e->now, sizeof e->now, "Z23_INSTALL_TEST_NOW_UNIX=%llu", now);
    fdd_env_push(e, e->now);
}

static const char *fdd_bin(void)
{
    const char *env = getenv("Z23_BOOTSTRAP_BIN");
    if (env != NULL && *env != '\0')
        return env;
    if (access("build/bin/z23-bootstrap", X_OK) == 0)
        return "build/bin/z23-bootstrap";
    return NULL;
}

static void fdd_fill(uint8_t *b, size_t n, uint8_t tag)
{
    for (size_t i = 0; i < n; i++)
        b[i] = (uint8_t)(tag + (uint8_t)(i * 17u));
}

static bool fdd_make_index(void)
{
    struct fd_platform_index idx;
    struct fd_platform_entry *e;
    enum fd_pindex_err err = FD_PINDEX_OK;
    memset(&idx, 0, sizeof idx);
    memcpy(idx.release_id, "slice81-default", sizeof "slice81-default");
    idx.seq = 9;
    idx.issued_at = 1796700000ull;
    idx.expires_at = 1799300000ull;
    idx.mirror_count = 1;
    memcpy(idx.mirrors[0], "https://z23.sh", sizeof "https://z23.sh");
    idx.platform_count = 1;
    e = &idx.platforms[0];
    memcpy(e->triple, "linux-x86_64", sizeof "linux-x86_64");
    memcpy(e->manifest_sha256, k_fdd_manifest, FD_HEX_LEN + 1u);
    memcpy(e->installer_sha256, k_fdd_installer, FD_HEX_LEN + 1u);
    memcpy(e->bootstrap_sha256, k_fdd_bootstrap, FD_HEX_LEN + 1u);
    return fd_pindex_format(&idx, g_fdd_index, sizeof g_fdd_index,
                             &g_fdd_index_len, &err);
}

static bool fdd_sign(uint8_t tag, struct fd_pindex_sig *sig, char *text,
                     size_t *len)
{
    uint8_t id[FD_PINDEX_ED_PK_LEN];
    uint8_t seed[ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE];
    fdd_fill(id, sizeof id, tag);
    fdd_fill(seed, sizeof seed, (uint8_t)(tag + 9u));
    if (!release_pindex_sign_pq(g_fdd_index, g_fdd_index_len, id, seed, sig))
        return false;
    return release_pindex_sig_format(sig, text, FD_PINDEX_SIG_TEXT_MAX, len);
}

static bool fdd_pins_line(char *dst, size_t cap, const char *prefix,
                          const struct fd_pindex_sig *sig)
{
    char ed[FD_PINDEX_ED_PK_LEN * 2u + 1u];
    char pq[FD_PINDEX_PQ_PK_LEN * 2u + 1u];
    int n;
    zcl_hex_encode(sig->ed_pk, FD_PINDEX_ED_PK_LEN, ed);
    zcl_hex_encode(sig->pq_pk, FD_PINDEX_PQ_PK_LEN, pq);
    n = snprintf(dst, cap, "%szrs1 %s 0 %s\n", prefix, ed, pq);
    return n > 0 && (size_t)n < cap;
}

static int fdd_prepare_crypto(void)
{
    int failures = 0;
    struct fd_pindex_sig s0;
    struct fd_pindex_sig s1;
    char second[700];
    FD_CHECK("canonical test index formats", fdd_make_index());
    if (g_fdd_index_len == 0)
        return failures + 1;
    FD_CHECK("signer 0 produces a real SLH-DSA envelope",
             fdd_sign(1, &s0, g_fdd_sig0, &g_fdd_sig0_len));
    FD_CHECK("signer 1 produces a real SLH-DSA envelope",
             fdd_sign(2, &s1, g_fdd_sig1, &g_fdd_sig1_len));
    FD_CHECK("threshold-1 pin file names signer 0",
             fdd_pins_line(g_fdd_pins1, sizeof g_fdd_pins1, "require-pq\n", &s0));
    FD_CHECK("threshold-2 second pin line names signer 1",
             fdd_pins_line(second, sizeof second, "", &s1));
    if (failures == 0) {
        int n = snprintf(g_fdd_pins2, sizeof g_fdd_pins2, "threshold 2\n%s%s",
                         g_fdd_pins1 + strlen("require-pq\n"), second);
        FD_CHECK("threshold-2 pin file fits", n > 0 && (size_t)n < sizeof g_fdd_pins2);
    }
    return failures;
}

static int fdd_run(const char *bin, struct fdd_env *env, const char *pins,
                   unsigned long long now, const char *seq, struct fdd_cap *cap)
{
    fdd_env_begin(env);
    if (pins != NULL) {
        (void)snprintf(env->pins, sizeof env->pins, "Z23_RELEASE_PINS_FILE=%s", pins);
        fdd_env_push(env, env->pins);
    }
    if (now != 0)
        fdd_env_now(env, now);
    if (seq != NULL) {
        (void)snprintf(env->seq, sizeof env->seq, "Z23_INSTALL_TEST_MIN_SEQ=%s", seq);
        fdd_env_push(env, env->seq);
    }
    (void)fdd_write("requests.log", "", 0);
    return fdd_exec(bin, env->v, cap);
}

static int fdd_case_unconfigured(const char *bin)
{
    int failures = 0;
    struct fdd_env env;
    struct fdd_cap cap;
    char log[1024];
    FD_CHECK("checked-in zrs1 pin block is the empty sentinel",
             k_baked_zrs1_pins[0] == '\0');
    FD_CHECK("unconfigured bootstrap runs",
             fdd_run(bin, &env, NULL, 0, NULL, &cap) == 0);
    FD_CHECK("unconfigured sentinel refuses",
             cap.rc == 1 && strstr(cap.err, "no release zrs1 pins are configured") != NULL &&
             strstr(cap.err, "Z23_RELEASE_PINS_FILE") != NULL &&
             strstr(cap.err, "z23-pin-v1") != NULL && cap.out[0] == '\0');
    FD_CHECK("unconfigured sentinel fetches nothing",
             fdd_slurp("requests.log", log, sizeof log) && log[0] == '\0');
    return failures;
}

static int fdd_case_resolves(const char *bin)
{
    int failures = 0;
    struct fdd_env env;
    struct fdd_cap cap;
    char log[2048];
    char want[400];
    char pins[700];
    (void)snprintf(pins, sizeof pins, "%s/pins1", g_fdd_root);
    (void)snprintf(want, sizeof want,
                   "z23-pindex-v1:slice81-default:9:linux-x86_64:%s:%s\n",
                   k_fdd_installer, k_fdd_manifest);
    FD_CHECK("default-url fixture files are written",
             fdd_write("index", g_fdd_index, g_fdd_index_len) &&
             fdd_write("sig", g_fdd_sig0, g_fdd_sig0_len) &&
             fdd_write("pins1", g_fdd_pins1, strlen(g_fdd_pins1)));
    FD_CHECK("default-url bootstrap runs",
             fdd_run(bin, &env, pins, 1797000000ull, NULL, &cap) == 0);
    FD_CHECK("default URLs verify quorum and resolve the platform digest",
             cap.rc == 0 && strcmp(cap.out, want) == 0 &&
             strstr(cap.err, "verified by 1 distinct pinned signer(s) of 1 (threshold 1)") != NULL);
    FD_CHECK("default URLs are the signed index and its signature",
             fdd_slurp("requests.log", log, sizeof log) &&
             strstr(log, "/release/z23-pindex-v1\n") != NULL &&
             strstr(log, "/release/z23-pindex-v1.sig\n") != NULL &&
             strstr(log, "RELEASE_PIN") == NULL && strstr(log, "z23-pin-v1") == NULL);
    return failures;
}

static int fdd_case_missing(const char *bin, const char *drop, const char *needle)
{
    int failures = 0;
    struct fdd_env env;
    struct fdd_cap cap;
    char log[2048];
    char pins[700];
    (void)snprintf(pins, sizeof pins, "%s/pins1", g_fdd_root);
    fdd_unlink(drop);
    FD_CHECK(needle, fdd_run(bin, &env, pins, 1797000000ull, NULL, &cap) == 0 &&
             cap.rc == 1 && strstr(cap.err, needle) != NULL &&
             strstr(cap.err, "agreed by") == NULL &&
             strstr(cap.out, "z23-pin-v1:") == NULL);
    FD_CHECK("a missing index object never falls back to z23-pin-v1",
             fdd_slurp("requests.log", log, sizeof log) &&
             strstr(log, "RELEASE_PIN") == NULL && strstr(log, "z23-pin-v1") == NULL);
    return failures;
}

static int fdd_case_verify_refuses(const char *bin, const char *pins_body,
                                   const char *sig, size_t sig_len,
                                   unsigned long long now, const char *seq,
                                   const char *needle)
{
    int failures = 0;
    struct fdd_env env;
    struct fdd_cap cap;
    char pins[700];
    (void)snprintf(pins, sizeof pins, "%s/pins-case", g_fdd_root);
    FD_CHECK(needle,
             fdd_write("index", g_fdd_index, g_fdd_index_len) &&
             fdd_write("sig", sig, sig_len) &&
             fdd_write("pins-case", pins_body, strlen(pins_body)) &&
             fdd_run(bin, &env, pins, now, seq, &cap) == 0 &&
             cap.rc == 1 && strstr(cap.err, needle) != NULL &&
             strstr(cap.out, "z23-pin-v1:") == NULL &&
             strstr(cap.err, "agreed by") == NULL);
    return failures;
}

static int case_origin_and_http_parser(void)
{
    int failures = 0;
    struct pdx_http_url url;
    int status = 0;
    size_t len = 0;
    const char *ok =
        "HTTP/1.1 200 OK\r\nX-Note: Content-Length: 5\r\nContent-Length: 12\r\n";
    const char *dup =
        "HTTP/1.0 200\r\nContent-Length: 9\r\ncontent-length: 9\r\n";
    const char *clash =
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nContent-Length: 8";
    const char *junk = "HTTP/1.1 200 OK\r\nContent-Length: 9 \r\n";
    const char *neg = "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n";
    const char *wide = "HTTP/1.1 2000 OK\r\nContent-Length: 1\r\n";

    FD_CHECK("explicit :443 matches an omitted https port",
             pdx_pins_same_origin("https://Evil.Example/pins",
                                  "https://evil.example:443/index"));
    FD_CHECK("http and https default ports differ",
             !pdx_pins_same_origin("https://evil.example/pins",
                                   "http://evil.example/index"));
    FD_CHECK("IPv6 brackets are stripped and hex case is ignored",
             pdx_pins_same_origin("http://[::AbCd]:9/p", "http://[::abcd]:9/s"));
    FD_CHECK("compressed and expanded IPv6 literals are the same origin",
             pdx_pins_origin_rejected(
                 "https://[::1]/pins",
                 "https://[0:0:0:0:0:0:0:1]/release/z23-pindex-v1",
                 "https://other.example/s"));
    FD_CHECK("dotted and hex IPv4-mapped tails are the same origin",
             pdx_pins_origin_rejected(
                 "https://[::ffff:192.0.2.1]/pins",
                 "https://[::ffff:c000:201]/release/z23-pindex-v1",
                 "https://other.example/s"));
    FD_CHECK("userinfo is not part of the origin",
             pdx_pins_same_origin("https://user:pw@[::1]/p",
                                  "https://[::1]:443/s"));
    FD_CHECK("a pin origin matching any signature URL is rejected",
             pdx_pins_origin_rejected(
                 "https://evil.example/p", "https://good.example/i",
                 "https://other.example/a, https://EVIL.example:443/b"));
    FD_CHECK("a pin origin matching the index is rejected",
             pdx_pins_origin_rejected("http://127.0.0.1:9/pins",
                                      "http://127.0.0.1:9/index",
                                      "https://other.example/sig"));
    FD_CHECK("a different host and port is not the index or signature origin",
             !pdx_pins_origin_rejected("https://pins.example/p",
                                       "https://good.example/i",
                                       "http://pins.example/s"));
    FD_CHECK("an explicit signature port matches the default",
             pdx_pins_origin_rejected("http://pins.example/p",
                                      "https://good.example/i",
                                      "http://pins.example:80/s"));
    FD_CHECK("an unparseable http pin URL is rejected",
             pdx_pins_origin_rejected("https://", "https://good.example/i",
                                      "https://other.example/s"));
    FD_CHECK("a local pin file is not an origin",
             !pdx_pins_origin_rejected("release-pins.txt",
                                       "https://good.example/i",
                                       "https://evil.example/s"));
    FD_CHECK("loopback target without whitespace parses",
             pdx_http_parse("http://127.0.0.1:9/release/z23-pindex-v1", &url));
    FD_CHECK("a request target with a space is refused before connect",
             !pdx_http_parse("http://127.0.0.1:9/a b", &url));
    FD_CHECK("a request target with CR LF is refused before connect",
             !pdx_http_parse("http://127.0.0.1:9/a\r\nX: y", &url));
    FD_CHECK("status is three digits",
             pdx_header_status(ok, strlen(ok), &status) && status == 200);
    FD_CHECK("a four-digit status does not accumulate",
             !pdx_header_status(wide, strlen(wide), &status));
    FD_CHECK("Content-Length matches at line start, not mid-line",
             pdx_header_length(ok, strlen(ok), &len) && len == 12);
    FD_CHECK("identical Content-Length repeats are one value",
             pdx_header_length(dup, strlen(dup), &len) && len == 9);
    FD_CHECK("conflicting Content-Length values are refused",
             !pdx_header_length(clash, strlen(clash), &len));
    FD_CHECK("Content-Length trailing junk is refused",
             !pdx_header_length(junk, strlen(junk), &len));
    FD_CHECK("a signed Content-Length is refused",
             !pdx_header_length(neg, strlen(neg), &len));
    return failures;
}

static int fdd_case_split_origin(const char *bin)
{
    int failures = 0;
    struct fdd_cap cap;
    char origin[96];
    char index[180];
    char sig[180];
    char pins[180];
    char log[2048];
    char *envp[8];

    (void)snprintf(origin, sizeof origin,
                   "Z23_INSTALL_TEST_ORIGIN=http://127.0.0.1:%u", g_fdd_port);
    (void)snprintf(index, sizeof index,
                   "Z23_RELEASE_INDEX_URL=http://127.0.0.1:%u/release/z23-pindex-v1",
                   g_fdd_port);
    (void)snprintf(sig, sizeof sig,
                   "Z23_RELEASE_INDEX_SIG_URL=http://other.example/sig, http://[::AbCd]:9/sig");
    (void)snprintf(pins, sizeof pins,
                   "Z23_RELEASE_PINS_FILE=http://[::abcd]:9/pins");
    envp[0] = origin;
    envp[1] = index;
    envp[2] = sig;
    envp[3] = pins;
    envp[4] = (char *)"Z23_INSTALL_TEST_UNAME_S=Linux";
    envp[5] = (char *)"Z23_INSTALL_TEST_UNAME_M=x86_64";
    envp[6] = (char *)"TMPDIR=/tmp";
    envp[7] = NULL;
    (void)fdd_write("requests.log", "", 0);
    FD_CHECK("split-host pin origin refuses",
             fdd_write("index", g_fdd_index, g_fdd_index_len) &&
             fdd_exec(bin, envp, &cap) == 0 && cap.rc == 1 &&
             strstr(cap.err, "same origin") != NULL &&
             strstr(cap.out, "z23-pin-v1:") == NULL &&
             fdd_slurp("requests.log", log, sizeof log) &&
             strstr(log, "/release/z23-pindex-v1\n") != NULL &&
             strstr(log, "/pins") == NULL);
    (void)snprintf(pins, sizeof pins,
                   "Z23_RELEASE_PINS_FILE=http://127.0.0.1:%u/pins", g_fdd_port);
    (void)snprintf(sig, sizeof sig,
                   "Z23_RELEASE_INDEX_SIG_URL=https://other.example/sig");
    envp[2] = sig;
    envp[3] = pins;
    (void)fdd_write("requests.log", "", 0);
    FD_CHECK("index-origin pin URL refuses",
             fdd_exec(bin, envp, &cap) == 0 && cap.rc == 1 &&
             strstr(cap.err, "same origin") != NULL &&
             fdd_slurp("requests.log", log, sizeof log) &&
             strstr(log, "/pins") == NULL);
    return failures;
}

static int case_default_signed_index(void)
{
    int failures = 0;
    const char *bin = fdd_bin();
    int lfd;
    char tmpl[PATH_MAX];
    char *made;
    char *pq;
    FD_CHECK("z23-bootstrap is built", bin != NULL);
    if (bin == NULL)
        return failures;
    made = test_mkdtemp(tmpl, sizeof tmpl, "z23-fdidx");
    FD_CHECK("loopback fixture directory is created", made != NULL);
    if (made == NULL)
        return failures;
    memcpy(g_fdd_root, made, strlen(made) + 1u);
    lfd = fdd_listen(&g_fdd_port);
    FD_CHECK("loopback HTTP fixture listens", lfd >= 0 && g_fdd_port != 0);
    if (lfd < 0) {
        (void)rmdir(g_fdd_root);
        return failures;
    }
    g_fdd_server = fork();
    if (g_fdd_server == 0) {
        (void)signal(SIGPIPE, SIG_IGN);
        fdd_server_loop(lfd);
        _exit(0);
    }
    close(lfd);
    FD_CHECK("loopback HTTP fixture is running", g_fdd_server > 0);
    if (g_fdd_server > 0) {
        failures += fdd_case_unconfigured(bin);
        failures += fdd_prepare_crypto();
        if (g_fdd_sig0_len > 0 && g_fdd_pins1[0] != '\0') {
            failures += fdd_case_resolves(bin);
            failures += fdd_case_missing(bin, "index",
                                         "could not fetch the signed platform index");
            FD_CHECK("index restored after 404",
                     fdd_write("index", g_fdd_index, g_fdd_index_len));
            failures += fdd_case_missing(bin, "sig",
                                         "could not fetch the platform-index signature");
            memcpy(g_fdd_bad, g_fdd_sig0, g_fdd_sig0_len + 1u);
            pq = strstr(g_fdd_bad, "\npq_sig=");
            if (pq != NULL && pq[8] != '\0')
                pq[8] = (char)(pq[8] == '0' ? '1' : '0');
            failures += fdd_case_verify_refuses(bin, g_fdd_pins1, g_fdd_bad,
                                                strlen(g_fdd_bad), 1797000000ull,
                                                NULL, "bad-slhdsa-signature");
            failures += fdd_case_verify_refuses(bin, g_fdd_pins2, g_fdd_sig0,
                                                g_fdd_sig0_len, 1797000000ull,
                                                NULL, "threshold-not-met");
            failures += fdd_case_verify_refuses(bin, g_fdd_pins1, g_fdd_sig0,
                                                g_fdd_sig0_len, 1799300001ull,
                                                NULL, "index-expired");
            failures += fdd_case_verify_refuses(bin, g_fdd_pins1, g_fdd_sig0,
                                                g_fdd_sig0_len, 1797000000ull,
                                                "10", "index-rollback-refused");
            failures += fdd_case_split_origin(bin);
        }
        kill(g_fdd_server, SIGTERM);
        (void)waitpid(g_fdd_server, NULL, 0);
        g_fdd_server = 0;
    }
    fdd_unlink("index");
    fdd_unlink("sig");
    fdd_unlink("pins1");
    fdd_unlink("pins-case");
    fdd_unlink("requests.log");
    (void)rmdir(g_fdd_root);
    return failures;
}
#endif

extern int case_pindex_real_crypto(void);

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

bool https_server_public_install_filepath_for_testing(const char *root,
                                                      const char *url,
                                                      char *out, size_t out_len);

enum { FD_STAGE_PATH = 4096 };

static int fd_stage_wait(pid_t pid)
{
    int st = 0;
    for (;;) {
        pid_t got = waitpid(pid, &st, 0);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    }
}

static int fd_stage_exec(char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    return fd_stage_wait(pid);
}

static int fd_stage_exec_err(char *const argv[], const char *err_path)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int err = open(err_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
        int nul = open("/dev/null", O_WRONLY);
        if (err < 0 || nul < 0 || dup2(err, STDERR_FILENO) < 0 ||
            dup2(nul, STDOUT_FILENO) < 0)
            _exit(127);
        execvp(argv[0], argv);
        _exit(127);
    }
    return fd_stage_wait(pid);
}

static bool fd_stage_write(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return false;
    if (fputs(text, f) < 0) {
        fclose(f);
        return false;
    }
    return fclose(f) == 0;
}

static bool fd_stage_elf(const char *path)
{
    unsigned char mag[4];
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return false;
    ssize_t n = read(fd, mag, sizeof mag);
    close(fd);
    return n == 4 && mag[0] == 0x7f && mag[1] == 'E' && mag[2] == 'L' &&
           mag[3] == 'F';
}

static bool fd_stage_copy(const char *src, const char *dst)
{
    int in = open(src, O_RDONLY);
    int out = open(dst, O_CREAT | O_TRUNC | O_WRONLY, 0755);
    char buf[8192];
    if (in < 0 || out < 0) {
        if (in >= 0)
            close(in);
        if (out >= 0)
            close(out);
        return false;
    }
    for (;;) {
        ssize_t n = read(in, buf, sizeof buf);
        if (n < 0) {
            close(in);
            close(out);
            return false;
        }
        if (n == 0)
            break;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w < 0) {
                close(in);
                close(out);
                return false;
            }
            off += w;
        }
    }
    close(in);
    return close(out) == 0;
}

static bool fd_stage_sums(const char *dir)
{
    pid_t pid = fork();
    if (pid < 0)
        return false;
    if (pid == 0) {
        if (chdir(dir) != 0)
            _exit(127);
        int fd = open("SHA256SUMS", O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (fd < 0 || dup2(fd, STDOUT_FILENO) < 0)
            _exit(127);
        execlp("sha256sum", "sha256sum", "z23", "AGENT_CARD.md",
               "z23-package-verify", "z23-acme", (char *)NULL);
        _exit(127);
    }
    return fd_stage_wait(pid) == 0;
}

static bool fd_stage_script(char *out, size_t n)
{
    const char *env = getenv("ZCL_DEV_SOURCE_ROOT");
    if (env && env[0] &&
        snprintf(out, n, "%s/platform/packaging/release/build_release.sh", env) > 0 &&
        access(out, R_OK) == 0)
        return true;
    return snprintf(out, n, "platform/packaging/release/build_release.sh") > 0 &&
           access(out, R_OK) == 0;
}

static bool fd_stage_maps(const char *root, const char *url, const char *suffix)
{
    char got[FD_STAGE_PATH];
    size_t n, s;
    if (!https_server_public_install_filepath_for_testing(root, url, got, sizeof got))
        return false;
    n = strlen(got);
    s = strlen(suffix);
    return n >= s && memcmp(got + (n - s), suffix, s) == 0;
}

static bool fd_stage_has(const char *path, const char *needle)
{
    FILE *f = fopen(path, "r");
    char line[1024];
    bool ok = false;
    if (!f)
        return false;
    while (fgets(line, sizeof line, f)) {
        if (strstr(line, needle)) {
            ok = true;
            break;
        }
    }
    fclose(f);
    return ok;
}

static bool fd_stage_release_fixture(const char *rel)
{
    char payload[FD_STAGE_PATH];
    char card[FD_STAGE_PATH];
    char verify[FD_STAGE_PATH];
    char acme[FD_STAGE_PATH];

    return snprintf(payload, sizeof payload, "%s/z23", rel) > 0 &&
           snprintf(card, sizeof card, "%s/AGENT_CARD.md", rel) > 0 &&
           snprintf(verify, sizeof verify, "%s/z23-package-verify", rel) > 0 &&
           snprintf(acme, sizeof acme, "%s/z23-acme", rel) > 0 &&
           fd_stage_write(payload, "payload\n") &&
           fd_stage_write(card, "card\n") &&
           fd_stage_write(verify, "verify\n") &&
           fd_stage_write(acme, "acme\n") && fd_stage_sums(rel);
}

static bool fd_stage_public_urls(const char *root)
{
    return fd_stage_maps(root, "/install.sh", "/install.sh") &&
           fd_stage_maps(root, "/install_z23.sh", "/install_z23.sh") &&
           fd_stage_maps(root, "/bootstrap/linux-x86_64/z23-bootstrap",
                         "/bootstrap/linux-x86_64/z23-bootstrap") &&
           fd_stage_maps(root, "/release/linux-x86_64/SHA256SUMS",
                         "/release/linux-x86_64/SHA256SUMS");
}

static int case_public_install_stage(void)
{
    int failures = 0;
    char script[FD_STAGE_PATH];
    char dir[FD_STAGE_PATH];
    char bin[FD_STAGE_PATH];
    char staged[FD_STAGE_PATH];
    char rel[FD_STAGE_PATH];
    char err[FD_STAGE_PATH];
    char err_pin[FD_STAGE_PATH];
    char boot[FD_STAGE_PATH];
    const char *truebin = "/usr/bin/true";
    char *cut[9];
    char *bad[9];

    FD_CHECK("build_release.sh is present for bash -n",
             fd_stage_script(script, sizeof script));
    FD_CHECK("bash -n platform/packaging/release/build_release.sh",
             failures == 0 &&
             fd_stage_exec((char *const[]){"bash", "-n", script, NULL}) == 0);
    if (access(truebin, X_OK) != 0)
        truebin = "/bin/true";
    if (!fd_stage_elf(truebin)) {
        printf("z23_front_door: SKIP public-install stage "
               "(host true(1) is not a Linux ELF)\n");
        return failures;
    }
    test_make_tmpdir(dir, sizeof dir, "front_door", "stage");
    snprintf(bin, sizeof bin, "%s/bin", dir);
    snprintf(staged, sizeof staged, "%s/out", dir);
    snprintf(rel, sizeof rel, "%s/linux-x86_64", dir);
    snprintf(err, sizeof err, "%s/stage.err", dir);
    snprintf(err_pin, sizeof err_pin, "%s/pin.err", dir);
    snprintf(boot, sizeof boot, "%s/z23-bootstrap", bin);
    FD_CHECK("public-install fixture directories",
             mkdir(bin, 0700) == 0 && mkdir(rel, 0700) == 0);
    FD_CHECK("bootstrap stand-in is the host ELF",
             fd_stage_copy(truebin, boot) && chmod(boot, 0755) == 0);
    FD_CHECK("release fixture manifest", fd_stage_release_fixture(rel));
    cut[0] = script;
    cut[1] = (char *)"--front-door";
    cut[2] = (char *)"--bin";
    cut[3] = bin;
    cut[4] = (char *)"--out";
    cut[5] = staged;
    cut[6] = (char *)"--release-src";
    cut[7] = rel;
    cut[8] = NULL;
    FD_CHECK("one --front-door invocation stages the verified tree",
             fd_stage_exec_err(cut, err) == 0);
    FD_CHECK("GET /install.sh, /install_z23.sh, bootstrap and release match the server map",
             fd_stage_public_urls(staged));
    FD_CHECK("verification summary has digests and staged paths",
             fd_stage_has(err, "manifest_sha256=") &&
             fd_stage_has(err, "installer_sha256=") &&
             fd_stage_has(err, "bootstrap_sha256=") &&
             fd_stage_has(err, "staged_installer=") &&
             fd_stage_has(err, "staged_bootstrap=") &&
             fd_stage_has(err, "staged_release="));
    bad[0] = script;
    bad[1] = (char *)"--front-door";
    bad[2] = (char *)"--bin";
    bad[3] = bin;
    bad[4] = (char *)"--out";
    bad[5] = staged;
    bad[6] = (char *)"--installer-sha256";
    bad[7] = (char *)"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    bad[8] = NULL;
    FD_CHECK("a wrong installer pin is refused",
             fd_stage_exec_err(bad, err_pin) != 0 &&
             fd_stage_has(err_pin, "does not match --installer-sha256"));
    test_rm_rf(dir);
    return failures;
}
#else
static int case_public_install_stage(void)
{
    return 0;
}
#endif

int test_z23_front_door(void)
{
    int failures = 0;
    failures += case_pin_parse();
    failures += case_pin_from_lines();
    failures += case_attestation_oversized();
    failures += case_attestation_controls();
    failures += case_agreement();
    failures += case_unreachable_list_bounds();
    failures += case_unreachable_list_overflow();
    failures += case_attest_arg();
    failures += case_platform();
    failures += case_platform_index();
    failures += case_pindex_real_crypto();
#if !defined(_WIN32) && defined(ZCL_TESTING)
    failures += case_origin_and_http_parser();
    failures += case_default_signed_index();
#endif
    failures += case_dns_query();
    failures += case_dns_parse();
    failures += case_shim_pin();
    failures += case_fetch_errors();
    failures += case_public_install_stage();
    printf("z23_front_door: %d failure(s)\n", failures);
    return failures;
}
