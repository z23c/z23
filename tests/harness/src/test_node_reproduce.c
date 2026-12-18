/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_node_reproduce — the comparator and the receipt codec behind
 * `z23 zcode node verify`.
 *
 *   1. It cannot be talked into the worthless check. Two receipts of the same
 *      producer class (publisher's hash vs publisher's hash) are refused;
 *      every producer combination is enumerated.
 *   2. PARTIAL is never a pass. A receipt naming even one component it could
 *      not rebuild yields PARTIAL and a false return, even when every
 *      compared byte matched.
 *   3. A mismatch is DIAGNOSED. Source, toolchain and claim are separated in
 *      evidence order; when evidence cannot separate them the answer is
 *      UNDIAGNOSED, not a guess.
 *   4. The codec refuses what it does not understand: an unknown directive,
 *      and an over-long artifact or unverified list, are rejections rather
 *      than truncations.
 *
 * Pure: nothing here builds, spawns, or touches a datadir. */

#include "test/test_core.h"

#include "base/hex.h"
#include "vcs/node_reproduce.h"
#include "command/native_zcode_node_reproduce.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>

#define NR_CHECK(name, expr) do {                                          \
    if (expr) { printf("  node_reproduce: %s... OK\n", (name)); }          \
    else { printf("  node_reproduce: %s... FAIL\n", (name)); failures++; } \
} while (0)

static const char SRC_A[65] =
    "1111111111111111111111111111111111111111111111111111111111111111";
static const char SRC_B[65] =
    "2222222222222222222222222222222222222222222222222222222222222222";
static const char TC_A[65] =
    "aaaa111111111111111111111111111111111111111111111111111111111111";
static const char TC_B[65] =
    "bbbb222222222222222222222222222222222222222222222222222222222222";

static void nr_fill(struct vcs_node_receipt *r, enum vcs_node_producer p,
                    const char *src, const char *tc, uint8_t seed,
                    uint64_t bytes)
{
    memset(r, 0, sizeof(*r));
    r->producer = (uint8_t)p;
    if (src)
        (void)snprintf(r->source_id, sizeof(r->source_id), "%s", src);
    if (tc)
        (void)snprintf(r->toolchain_id, sizeof(r->toolchain_id), "%s", tc);
    r->artifact_count = 1;
    (void)snprintf(r->artifacts[0].path, sizeof(r->artifacts[0].path),
                   "bin/z23");
    memset(r->artifacts[0].sha3, seed, 32);
    r->artifacts[0].bytes = bytes;
}

static void nr_add_gap(struct vcs_node_receipt *r, const char *c,
                       const char *why)
{
    (void)snprintf(r->unverified[r->unverified_count].component,
                   VCS_NODE_REPRO_PATH_MAX, "%s", c);
    (void)snprintf(r->unverified[r->unverified_count].reason,
                   VCS_NODE_REPRO_TEXT_MAX, "%s", why);
    r->unverified_count++;
}

static enum vcs_node_repro_verdict nr_run(
    const struct vcs_node_receipt *a, const struct vcs_node_receipt *b,
    struct vcs_node_repro_report *rep, bool *returned)
{
    bool r = vcs_node_reproduce_compare(a, b, rep);
    if (returned)
        *returned = r;
    return (enum vcs_node_repro_verdict)rep->verdict;
}

/* ── 1. the refusal that makes the whole thing worth running ───────────── */

static int t_refuses_self_referential_compare(void)
{
    int failures = 0;
    struct vcs_node_receipt a, b;
    struct vcs_node_repro_report rep;
    bool ret = true;

    /* Every combination that is NOT (received, local-rebuild). A publisher's
     * hash checked against the publisher's hash is one participant agreeing
     * with themselves; there must be no argument list that reaches a
     * comparison. */
    const enum vcs_node_producer all[] = {
        VCS_NODE_PRODUCER_UNKNOWN, VCS_NODE_PRODUCER_RECEIVED,
        VCS_NODE_PRODUCER_LOCAL_REBUILD
    };
    for (size_t i = 0; i < 3; i++) {
        for (size_t j = 0; j < 3; j++) {
            if (all[i] == VCS_NODE_PRODUCER_RECEIVED &&
                all[j] == VCS_NODE_PRODUCER_LOCAL_REBUILD)
                continue;
            nr_fill(&a, all[i], SRC_A, TC_A, 0x11, 100);
            nr_fill(&b, all[j], SRC_A, TC_A, 0x11, 100);
            char name[128];
            (void)snprintf(name, sizeof(name),
                           "refuses (%s, %s) — identical bytes must not pass",
                           vcs_node_producer_string(all[i]),
                           vcs_node_producer_string(all[j]));
            enum vcs_node_repro_verdict v = nr_run(&a, &b, &rep, &ret);
            NR_CHECK(name, v == VCS_NODE_REPRO_NOT_LOCAL && !ret &&
                               rep.compared == 0 && rep.row_count == 0);
        }
    }

    /* And the ONE accepted orientation really does compare. */
    nr_fill(&a, VCS_NODE_PRODUCER_RECEIVED, SRC_A, TC_A, 0x11, 100);
    nr_fill(&b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_A, 0x11, 100);
    NR_CHECK("accepts (received, local-rebuild)",
             nr_run(&a, &b, &rep, &ret) == VCS_NODE_REPRO_MATCH && ret);

    NR_CHECK("NULL receipts are receipt-invalid, never a pass",
             nr_run(NULL, &b, &rep, &ret) == VCS_NODE_REPRO_RECEIPT_INVALID &&
                 !ret &&
                 nr_run(&a, NULL, &rep, &ret) ==
                     VCS_NODE_REPRO_RECEIPT_INVALID &&
                 !ret);
    return failures;
}

/* ── 2. partial is never success ───────────────────────────────────────── */

static int t_partial_is_not_success(void)
{
    int failures = 0;
    struct vcs_node_receipt a, b;
    struct vcs_node_repro_report rep;
    bool ret = true;

    nr_fill(&a, VCS_NODE_PRODUCER_RECEIVED, SRC_A, TC_A, 0x11, 100);
    nr_fill(&b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_A, 0x11, 100);
    NR_CHECK("no gaps + identical bytes = match, returns true",
             nr_run(&a, &b, &rep, &ret) == VCS_NODE_REPRO_MATCH && ret &&
                 rep.matched == 1 && rep.differed == 0 &&
                 rep.unverified == 0);

    /* One component the rebuild could not produce. Every compared byte still
     * matches. This must NOT be a pass. */
    nr_add_gap(&b, "vendor/lib/libcrypto.a", "prebuilt archive linked as-is");
    NR_CHECK("one unverified component turns match into partial",
             nr_run(&a, &b, &rep, &ret) == VCS_NODE_REPRO_PARTIAL);
    NR_CHECK("partial returns FALSE — a caller reading only the bool is safe",
             !ret);
    NR_CHECK("partial still reports every byte it did match",
             rep.matched == 1 && rep.differed == 0);
    NR_CHECK("the gap is carried into the report, not left in the receipt",
             rep.unverified == 1 && rep.gap_count == 1 &&
                 strcmp(rep.gaps[0].component, "vendor/lib/libcrypto.a") == 0);
    NR_CHECK("the gap names which side could not rebuild it",
             strstr(rep.gaps[0].reason, "rebuilt:") == rep.gaps[0].reason);

    /* A gap on the RECEIVED side counts too. */
    nr_fill(&b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_A, 0x11, 100);
    nr_add_gap(&a, "sapling-params", "not shipped in the artifact");
    NR_CHECK("a gap declared by the received side also blocks a full pass",
             nr_run(&a, &b, &rep, &ret) == VCS_NODE_REPRO_PARTIAL && !ret &&
                 rep.gap_count == 1);
    return failures;
}

/* ── 3. a mismatch is diagnosed, or honestly refused ───────────────────── */

/* Evidence order: a differing source is named before a toolchain
 * difference can be. */
static int nr_check_source_outranks_toolchain(
    struct vcs_node_receipt *a, struct vcs_node_receipt *b,
    struct vcs_node_repro_report *rep, bool *ret)
{
    int failures = 0;

    /* Different source: says nothing about the publisher. Checked FIRST, so
     * a wrong checkout can never be reported as a false publisher claim. */
    nr_fill(a, VCS_NODE_PRODUCER_RECEIVED, SRC_A, TC_A, 0x11, 100);
    nr_fill(b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_B, TC_B, 0x22, 100);
    NR_CHECK("different source outranks a toolchain difference",
             nr_run(a, b, rep, ret) == VCS_NODE_REPRO_SOURCE_DIFFERS &&
                 !*ret && !rep->source_id_agrees && rep->source_id_known);

    /* Same source, different toolchain: the ordinary, benign explanation. */
    nr_fill(b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_B, 0x22, 100);
    NR_CHECK("same source + different toolchain = toolchain-differs",
             nr_run(a, b, rep, ret) == VCS_NODE_REPRO_TOOLCHAIN_DIFFERS &&
                 !*ret && rep->source_id_agrees && rep->toolchain_known &&
                 !rep->toolchain_agrees);
    return failures;
}

/* All declared inputs agree and the output does not: the claim is false and
 * the differing artifact is named with a rule. */
static int nr_check_claim_false_names_row(
    struct vcs_node_receipt *a, struct vcs_node_receipt *b,
    struct vcs_node_repro_report *rep, bool *ret)
{
    int failures = 0;

    /* Same source AND same toolchain, different bytes: every declared input
     * agrees and the output does not. */
    nr_fill(b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_A, 0x22, 100);
    NR_CHECK("same source + same toolchain + different bytes = claim-false",
             nr_run(a, b, rep, ret) == VCS_NODE_REPRO_CLAIM_FALSE &&
                 !*ret && rep->source_id_agrees && rep->toolchain_agrees &&
                 rep->differed == 1);
    NR_CHECK("the differing artifact is named with a rule, not a bare false",
             rep->row_count == 1 &&
                 rep->rows[0].rule == VCS_NODE_ROW_CONTENT_DIFFERS &&
                 strcmp(rep->rows[0].path, "bin/z23") == 0 &&
                 rep->rows[0].detail[0] != '\0');
    return failures;
}

/* Missing identities: UNDIAGNOSED rather than a guess, and two unknowns
 * never read as agreement. */
static int nr_check_unknown_identity_refusals(
    struct vcs_node_receipt *a, struct vcs_node_receipt *b,
    struct vcs_node_repro_report *rep, bool *ret)
{
    int failures = 0;

    /* Missing source identity: refuse to name a culprit. */
    nr_fill(a, VCS_NODE_PRODUCER_RECEIVED, NULL, TC_A, 0x11, 100);
    nr_fill(b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_A, 0x22, 100);
    NR_CHECK("no source identity on one side = undiagnosed, not a guess",
             nr_run(a, b, rep, ret) == VCS_NODE_REPRO_UNDIAGNOSED &&
                 !*ret && !rep->source_id_known);

    /* Missing toolchain identity: same refusal, one step later. */
    nr_fill(a, VCS_NODE_PRODUCER_RECEIVED, SRC_A, NULL, 0x11, 100);
    nr_fill(b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_A, 0x22, 100);
    NR_CHECK("no toolchain identity on one side = undiagnosed",
             nr_run(a, b, rep, ret) == VCS_NODE_REPRO_UNDIAGNOSED &&
                 !*ret && rep->source_id_agrees && !rep->toolchain_known);

    /* Two absent identities must not read as agreement. */
    nr_fill(a, VCS_NODE_PRODUCER_RECEIVED, NULL, NULL, 0x11, 100);
    nr_fill(b, VCS_NODE_PRODUCER_LOCAL_REBUILD, NULL, NULL, 0x22, 100);
    NR_CHECK("unknown never equals unknown",
             nr_run(a, b, rep, ret) == VCS_NODE_REPRO_UNDIAGNOSED &&
                 !rep->source_id_agrees && !rep->toolchain_agrees);
    return failures;
}

static int t_mismatch_is_diagnosed(void)
{
    int failures = 0;
    struct vcs_node_receipt a, b;
    struct vcs_node_repro_report rep;
    bool ret = true;

    failures += nr_check_source_outranks_toolchain(&a, &b, &rep, &ret);
    failures += nr_check_claim_false_names_row(&a, &b, &rep, &ret);
    failures += nr_check_unknown_identity_refusals(&a, &b, &rep, &ret);
    return failures;
}

/* ── 4. per-artifact rules and the empty case ──────────────────────────── */

static int t_rows_and_empty(void)
{
    int failures = 0;
    struct vcs_node_receipt a, b;
    struct vcs_node_repro_report rep;
    bool ret = true;

    nr_fill(&a, VCS_NODE_PRODUCER_RECEIVED, SRC_A, TC_A, 0x11, 100);
    nr_fill(&b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_A, 0x11, 250);
    (void)nr_run(&a, &b, &rep, &ret);
    NR_CHECK("a size difference is reported as size-differs with both counts",
             rep.row_count == 1 &&
                 rep.rows[0].rule == VCS_NODE_ROW_SIZE_DIFFERS &&
                 strstr(rep.rows[0].detail, "100") &&
                 strstr(rep.rows[0].detail, "250"));

    /* An artifact only one side emitted is a NAMED row, never a silent drop. */
    nr_fill(&a, VCS_NODE_PRODUCER_RECEIVED, SRC_A, TC_A, 0x11, 100);
    nr_fill(&b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_A, 0x11, 100);
    b.artifact_count = 0;
    (void)nr_run(&a, &b, &rep, &ret);
    NR_CHECK("an artifact the rebuild did not emit is named",
             rep.compared == 1 && rep.differed == 1 && rep.row_count == 1 &&
                 rep.rows[0].rule == VCS_NODE_ROW_MISSING_FROM_REBUILD);

    nr_fill(&b, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_A, 0x11, 100);
    a.artifact_count = 0;
    (void)nr_run(&a, &b, &rep, &ret);
    NR_CHECK("an artifact only the rebuild emitted is named too",
             rep.compared == 1 && rep.differed == 1 && rep.row_count == 1 &&
                 rep.rows[0].rule == VCS_NODE_ROW_MISSING_FROM_RECEIVED);

    /* Nothing compared is emphatically not a pass. */
    a.artifact_count = 0;
    b.artifact_count = 0;
    NR_CHECK("zero artifacts is no-artifacts, never match",
             nr_run(&a, &b, &rep, &ret) == VCS_NODE_REPRO_NO_ARTIFACTS &&
                 !ret && rep.compared == 0);
    return failures;
}

/* ── 5. the receipt codec ──────────────────────────────────────────────── */

static int t_codec_roundtrip(void)
{
    int failures = 0;
    struct vcs_node_receipt in, out;
    nr_fill(&in, VCS_NODE_PRODUCER_LOCAL_REBUILD, SRC_A, TC_A, 0x5a, 4242);
    (void)snprintf(in.toolchain_desc, sizeof(in.toolchain_desc),
                   "GCC: (Ubuntu 14.2.0) 14.2.0");
    (void)snprintf(in.artifacts[1].path, VCS_NODE_REPRO_PATH_MAX,
                   "bin/z23-package-verify");
    memset(in.artifacts[1].sha3, 0x7e, 32);
    in.artifacts[1].bytes = 99;
    in.artifact_count = 2;
    nr_add_gap(&in, "vendor/lib/libsecp256k1.a", "committed binary, no source");

    char buf[4096];
    size_t n = vcs_node_receipt_encode(&in, buf, sizeof(buf));
    NR_CHECK("encode produces bytes", n > 0 && n < sizeof(buf));

    char why[256] = "";
    NR_CHECK("decode accepts what encode wrote",
             vcs_node_receipt_decode(buf, n, &out, why, sizeof(why)));
    NR_CHECK("round-trip preserves producer, identities and both lists",
             out.producer == in.producer &&
                 strcmp(out.source_id, in.source_id) == 0 &&
                 strcmp(out.toolchain_id, in.toolchain_id) == 0 &&
                 strcmp(out.toolchain_desc, in.toolchain_desc) == 0 &&
                 out.artifact_count == 2 && out.unverified_count == 1 &&
                 strcmp(out.artifacts[1].path,
                        "bin/z23-package-verify") == 0 &&
                 out.artifacts[1].bytes == 99 &&
                 memcmp(out.artifacts[0].sha3, in.artifacts[0].sha3, 32) == 0 &&
                 strcmp(out.unverified[0].component,
                        "vendor/lib/libsecp256k1.a") == 0);

    /* An encode that does not fit must report 0, never a truncated receipt
     * that decodes into a SHORTER artifact list than the build produced. */
    char tiny[16];
    NR_CHECK("encode refuses rather than truncating",
             vcs_node_receipt_encode(&in, tiny, sizeof(tiny)) == 0);
    return failures;
}

static int t_codec_rejections(void)
{
    int failures = 0;
    struct vcs_node_receipt out;
    char why[256];

#define NR_BAD(name, text) do {                                            \
    why[0] = '\0';                                                         \
    bool ok = vcs_node_receipt_decode((text), strlen(text), &out, why,     \
                                      sizeof(why));                        \
    NR_CHECK(name, !ok && why[0] != '\0');                                 \
} while (0)

    NR_BAD("rejects an empty receipt", "");
    NR_BAD("rejects a missing schema line", "producer received\n");
    NR_BAD("rejects a wrong schema line",
           "zcl.node_repro_receipt.v2\nproducer received\n");
    NR_BAD("rejects a receipt that names no producer",
           VCS_NODE_REPRO_SCHEMA "\nsource_id "
           "1111111111111111111111111111111111111111111111111111111111111111\n");
    NR_BAD("rejects an unknown producer",
           VCS_NODE_REPRO_SCHEMA "\nproducer publisher\n");
    /* An unknown directive may change the verdict: rejection, never a skip. */
    NR_BAD("rejects an unknown directive rather than skipping it",
           VCS_NODE_REPRO_SCHEMA "\nproducer received\ntrust_me yes\n");
    NR_BAD("rejects a short source_id",
           VCS_NODE_REPRO_SCHEMA "\nproducer received\nsource_id abcd\n");
    NR_BAD("rejects an uppercase source_id (encode never emits one)",
           VCS_NODE_REPRO_SCHEMA "\nproducer received\nsource_id "
           "AAAA111111111111111111111111111111111111111111111111111111111111\n");
    NR_BAD("rejects an artifact with no byte count",
           VCS_NODE_REPRO_SCHEMA "\nproducer received\nartifact "
           "1111111111111111111111111111111111111111111111111111111111111111\n");
    NR_BAD("rejects a non-decimal byte count",
           VCS_NODE_REPRO_SCHEMA "\nproducer received\nartifact "
           "1111111111111111111111111111111111111111111111111111111111111111"
           " 0x10 bin/z23\n");
    NR_BAD("rejects an artifact with no path",
           VCS_NODE_REPRO_SCHEMA "\nproducer received\nartifact "
           "1111111111111111111111111111111111111111111111111111111111111111"
           " 10\n");
    NR_BAD("rejects an unverified component with no reason",
           VCS_NODE_REPRO_SCHEMA "\nproducer received\nunverified libfoo.a\n");
#undef NR_BAD

    /* Over-long lists are REJECTED, not truncated: a truncated unverified list
     * silently excludes a component from the verdict. */
    char big[VCS_NODE_REPRO_MAX_WIRE_BYTES];
    int w = snprintf(big, sizeof(big), "%s\nproducer received\n",
                     VCS_NODE_REPRO_SCHEMA);
    for (unsigned i = 0; i <= VCS_NODE_REPRO_MAX_UNVERIFIED; i++)
        w += snprintf(big + w, sizeof(big) - (size_t)w,
                      "unverified c%u not rebuilt here\n", i);
    why[0] = '\0';
    NR_CHECK("rejects more unverified rows than it can hold",
             !vcs_node_receipt_decode(big, (size_t)w, &out, why,
                                      sizeof(why)) && why[0] != '\0');

    w = snprintf(big, sizeof(big), "%s\nproducer received\n",
                 VCS_NODE_REPRO_SCHEMA);
    for (unsigned i = 0; i <= VCS_NODE_REPRO_MAX_ARTIFACTS; i++)
        w += snprintf(big + w, sizeof(big) - (size_t)w,
                      "artifact %064u 1 bin/a%u\n", 0, i);
    why[0] = '\0';
    NR_CHECK("rejects more artifacts than it can hold",
             !vcs_node_receipt_decode(big, (size_t)w, &out, why,
                                      sizeof(why)) && why[0] != '\0');

    /* Comments, blank lines and CRLF are ordinary text, not errors. */
    const char *tolerant =
        VCS_NODE_REPRO_SCHEMA "\r\n"
        "# written by tools/command/native_zcode_node_reproduce.c\r\n"
        "\r\n"
        "producer local-rebuild\r\n"
        "artifact "
        "1111111111111111111111111111111111111111111111111111111111111111"
        " 7 bin/z23\r\n";
    why[0] = '\0';
    NR_CHECK("tolerates comments, blank lines and CRLF",
             vcs_node_receipt_decode(tolerant, strlen(tolerant), &out, why,
                                     sizeof(why)) &&
                 out.producer == VCS_NODE_PRODUCER_LOCAL_REBUILD &&
                 out.artifact_count == 1 && out.artifacts[0].bytes == 7 &&
                 strcmp(out.artifacts[0].path, "bin/z23") == 0);
    return failures;
}

/* ── 6. every verdict and rule has a printable name ────────────────────── */

static int t_names_are_total(void)
{
    int failures = 0;
    bool ok = true;
    for (int v = VCS_NODE_REPRO_UNEVALUATED;
         v <= VCS_NODE_REPRO_RECEIPT_INVALID; v++) {
        const char *s =
            vcs_node_repro_verdict_string((enum vcs_node_repro_verdict)v);
        if (!s || !s[0] || strcmp(s, "unknown-verdict") == 0)
            ok = false;
    }
    NR_CHECK("every verdict renders a name (typed JSON never prints a number)",
             ok);
    ok = true;
    for (int r = VCS_NODE_ROW_MATCH; r <= VCS_NODE_ROW_MISSING_FROM_RECEIVED;
         r++) {
        const char *s =
            vcs_node_repro_rule_string((enum vcs_node_repro_rule)r);
        if (!s || !s[0] || strcmp(s, "unknown-rule") == 0)
            ok = false;
    }
    NR_CHECK("every per-artifact rule renders a name", ok);
    NR_CHECK("only match is spelled match among the verdicts",
             strcmp(vcs_node_repro_verdict_string(VCS_NODE_REPRO_MATCH),
                    "match") == 0 &&
                 strcmp(vcs_node_repro_verdict_string(VCS_NODE_REPRO_PARTIAL),
                        "partial") == 0);
    return failures;
}

/* ── 8. the in-process reproducer: receipt, refusals, failures ─────── */

static bool nrp_write(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fputs(text, f) >= 0;
    return fclose(f) == 0 && ok;
}

static size_t nrp_read(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = '\0';
    return n;
}

static bool nrp_exists(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    fclose(f);
    return true;
}

/* A checkout with the given Makefile and two vendored archives, one of
 * which carries a provenance manifest. */
static bool nrp_checkout(const char *root, const char *makefile)
{
    char p[512];
    if (mkdir(root, 0777) != 0 && errno != EEXIST)
        return false;
    (void)snprintf(p, sizeof(p), "%s/vendor", root);
    (void)mkdir(p, 0777);
    (void)snprintf(p, sizeof(p), "%s/vendor/lib", root);
    (void)mkdir(p, 0777);
    (void)snprintf(p, sizeof(p), "%s/vendor/provenance", root);
    (void)mkdir(p, 0777);
    (void)snprintf(p, sizeof(p), "%s/Makefile", root);
    if (!nrp_write(p, makefile))
        return false;
    (void)snprintf(p, sizeof(p), "%s/vendor/lib/libfoo.a", root);
    (void)nrp_write(p, "archive");
    (void)snprintf(p, sizeof(p), "%s/vendor/lib/libbar.a", root);
    (void)nrp_write(p, "archive");
    (void)snprintf(p, sizeof(p), "%s/vendor/provenance/libfoo.manifest", root);
    return nrp_write(p, "manifest\n");
}

static struct zcl_node_reproduce_request nrp_req(const char *src,
                                                 const char *scratch,
                                                 const char *out)
{
    struct zcl_node_reproduce_request r = {
        src, scratch, out, "default", 2, 600,
    };
    return r;
}

static const char NRP_OK_MAKEFILE[] =
    "z23:\n"
    "\tmkdir -p $(BUILD_DIR)/bin\n"
    "\tprintf 'fixture-bytes' > $(BUILD_DIR)/bin/z23\n";

static int nrp_check_receipt_text(const char *text, size_t n)
{
    int failures = 0;
    unsigned char digest[32];
    char hex[65], want[160], why[200] = "";
    zcl_sha3_256((const unsigned char *)"fixture-bytes", 13, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    (void)snprintf(want, sizeof(want), "artifact %s 13 bin/z23\n", hex);
    NR_CHECK("the artifact row names the SHA3-256 and size of the bytes built",
             strstr(text, want) != NULL);
    NR_CHECK("the receipt opens with the schema and producer lines",
             strncmp(text, "zcl.node_repro_receipt.v1\n"
                           "producer local-rebuild\n", 48) == 0);
    NR_CHECK("the default profile is named in the toolchain description",
             strstr(text, "toolchain_desc make default profile") != NULL);
    NR_CHECK("an archive with no manifest is named 'already present'",
             strstr(text, "unverified vendor/lib/libbar.a archive "
                          "already present on this host") != NULL);
    NR_CHECK("an archive with a manifest is named 'prebuilt'",
             strstr(text, "unverified vendor/lib/libfoo.a prebuilt "
                          "archive") != NULL);
    NR_CHECK("the two fixed gaps are always named",
             strstr(text, "unverified lto-intermediate-objects") != NULL &&
                 strstr(text, "unverified host-toolchain") != NULL);
    NR_CHECK("no source_id line without a source identity tool",
             strstr(text, "source_id ") == NULL);
    struct vcs_node_receipt rec;
    NR_CHECK("the receipt decodes with the comparator's own codec",
             vcs_node_receipt_decode(text, n, &rec, why, sizeof(why)) &&
                 rec.artifact_count == 1 && rec.unverified_count == 4);
    return failures;
}

static int t_reproduce_receipt_format(void)
{
    int failures = 0;
    char dir[256], src[320], scratch[320], out[320], log[512] = "";
    test_make_tmpdir(dir, sizeof(dir), "nodereproduce", "receipt");
    (void)snprintf(src, sizeof(src), "%s/src", dir);
    (void)snprintf(scratch, sizeof(scratch), "%s/scratch", dir);
    (void)snprintf(out, sizeof(out), "%s/receipt", dir);
    NR_CHECK("a fixture checkout is written",
             nrp_checkout(src, NRP_OK_MAKEFILE));

    struct zcl_node_reproduce_request req = nrp_req(src, scratch, out);
    NR_CHECK("a successful local build exits 0",
             zcl_native_node_reproduce(&req, log, sizeof(log)) == 0);

    static char text[16384];
    size_t n = nrp_read(out, text, sizeof(text));
    NR_CHECK("the receipt is written where it was asked", n > 0);
    failures += nrp_check_receipt_text(text, n);
    char build_log[320];
    (void)snprintf(build_log, sizeof(build_log), "%s/build.log", scratch);
    NR_CHECK("the build log is kept beside the build",
             nrp_exists(build_log));
    test_rm_rf_recursive(dir);
    return failures;
}

/* Every refusal is exit 2 and writes nothing: the reproducer never builds
 * a tree it was told not to, and never leaves a receipt behind. */
static int t_reproduce_refusals(void)
{
    int failures = 0;
    char dir[256], src[320], scratch[320], out[320], bare[320];
    test_make_tmpdir(dir, sizeof(dir), "nodereproduce", "refusals");
    (void)snprintf(src, sizeof(src), "%s/src", dir);
    (void)snprintf(scratch, sizeof(scratch), "%s/scratch", dir);
    (void)snprintf(out, sizeof(out), "%s/receipt", dir);
    (void)snprintf(bare, sizeof(bare), "%s/bare", dir);
    NR_CHECK("a fixture checkout is written",
             nrp_checkout(src, NRP_OK_MAKEFILE));
    (void)mkdir(bare, 0777);

    struct zcl_node_reproduce_request r = nrp_req(src, scratch, out);
    r.out_path = NULL;
    NR_CHECK("no receipt path is refused with exit 2",
             zcl_native_node_reproduce(&r, NULL, 0) == 2);
    (void)snprintf(src, sizeof(src), "%s/no-such-tree", dir);
    r = nrp_req(src, scratch, out);
    NR_CHECK("a source that is not a directory is refused with exit 2",
             zcl_native_node_reproduce(&r, NULL, 0) == 2);
    r = nrp_req(bare, scratch, out);
    NR_CHECK("a source with no Makefile is refused with exit 2",
             zcl_native_node_reproduce(&r, NULL, 0) == 2);
    r = nrp_req(bare, scratch, out);
    r.profile = "trust-me";
    NR_CHECK("an unknown profile is refused with exit 2",
             zcl_native_node_reproduce(&r, NULL, 0) == 2);
    r.profile = "default";
    r.jobs = 0;
    NR_CHECK("zero jobs is refused with exit 2",
             zcl_native_node_reproduce(&r, NULL, 0) == 2);
    NR_CHECK("a refusal writes no receipt", !nrp_exists(out));
    test_rm_rf_recursive(dir);
    return failures;
}

/* A build that fails, or that finishes without producing the artifact, is
 * exit 1 and writes no receipt. */
static int t_reproduce_build_failures(void)
{
    int failures = 0;
    char dir[256], src[320], scratch[320], out[320], log[512] = "";
    test_make_tmpdir(dir, sizeof(dir), "nodereproduce", "buildfail");
    (void)snprintf(src, sizeof(src), "%s/src", dir);
    (void)snprintf(scratch, sizeof(scratch), "%s/scratch", dir);
    (void)snprintf(out, sizeof(out), "%s/receipt", dir);
    NR_CHECK("a failing checkout is written",
             nrp_checkout(src, "z23:\n\tfalse\n"));
    struct zcl_node_reproduce_request r = nrp_req(src, scratch, out);
    NR_CHECK("a make that fails is exit 1",
             zcl_native_node_reproduce(&r, log, sizeof(log)) == 1);
    NR_CHECK("a failed build writes no receipt", !nrp_exists(out));
    NR_CHECK("the failure's own output is kept for the caller", log[0] != '\0');

    NR_CHECK("a checkout that builds nothing is written",
             nrp_checkout(src, "z23:\n\ttrue\n"));
    NR_CHECK("a build that produces no artifact is exit 1",
             zcl_native_node_reproduce(&r, log, sizeof(log)) == 1);
    NR_CHECK("a build with no artifact writes no receipt", !nrp_exists(out));
    test_rm_rf_recursive(dir);
    return failures;
}

/* The release profile resolves CFLAGS through make, rewrites -march=native to
 * the portable baseline, and names the epoch it pinned. The fixture writes the
 * flags it was built with, so the artifact size proves the rewrite happened. */
static int t_reproduce_release_profile(void)
{
    int failures = 0;
    char dir[256], src[320], scratch[320], out[320], want[160];
    test_make_tmpdir(dir, sizeof(dir), "nodereproduce", "release");
    (void)snprintf(src, sizeof(src), "%s/src", dir);
    (void)snprintf(scratch, sizeof(scratch), "%s/scratch", dir);
    (void)snprintf(out, sizeof(out), "%s/receipt", dir);
    NR_CHECK("a release checkout is written",
             nrp_checkout(src,
                          "CFLAGS = -O2 -march=native\n"
                          "z23:\n"
                          "\tmkdir -p $(BUILD_DIR)/bin\n"
                          "\tprintf '%s' '$(CFLAGS)' > $(BUILD_DIR)/bin/z23\n"));
    struct zcl_node_reproduce_request r = nrp_req(src, scratch, out);
    r.profile = "release";
    NR_CHECK("the release profile builds and exits 0",
             zcl_native_node_reproduce(&r, NULL, 0) == 0);
    static char text[16384];
    size_t n = nrp_read(out, text, sizeof(text));
    unsigned char digest[32];
    char hex[65];
    const char *flags = "-O2 -march=x86-64-v3";
    zcl_sha3_256((const unsigned char *)flags, strlen(flags), digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    (void)snprintf(want, sizeof(want), "artifact %s %zu bin/z23\n", hex,
                   strlen(flags));
    NR_CHECK("the artifact was built with the rewritten portable flags",
             n > 0 && strstr(text, want) != NULL);
    NR_CHECK("the release description names the pinned epoch",
             strstr(text, "tools/release.sh release profile, "
                          "SOURCE_DATE_EPOCH=") != NULL);
    test_rm_rf_recursive(dir);
    return failures;
}

/* S463 uses real SHAKE-192s keys and signatures, never crypto stubs. */
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "base/cleanse.h"

static bool nr_pq_random(void *ctx, uint8_t *out, size_t n)
{
    uint8_t *counter = ctx;
    for (size_t i = 0; i < n; ++i) out[i] = (*counter)++;
    return true;
}

/* Full-sized backing objects keep every alias argument within a real object,
 * including the 96-byte key, 48-byte pin and sizeof(proof) views. */
union nr_pq_buffer {
    struct vcs_node_reproduce_pq proof;
    size_t length;
    struct {
        uint8_t prefix[VCS_NODE_REPRO_PQ_WIRE_BYTES];
        struct vcs_node_reproduce_pq proof;
        size_t length;
        uint8_t sk[96];
    } tail;
    uint8_t bytes[VCS_NODE_REPRO_PQ_WIRE_BYTES + 512];
};

static int nr_pq_alias_tests(struct vcs_node_reproduce_pq *p, uint8_t sk[96],
                             const uint8_t *wire)
{
    int failures = 0;
    union nr_pq_buffer a = {0}, b = {0}, c = {0}, d = {0};
    union nr_pq_buffer *slots[] = {&a, &b, &c, &d};
    /* Every pair among proof, key, full-capacity output, and length. */
    for (size_t i = 0; i < 4; ++i) {
        for (size_t j = i + 1; j < 4; ++j) {
            void *args[] = {slots[0], slots[1], slots[2], slots[3]};
            args[j] = args[i];
            NR_CHECK("PQ sign pairwise alias refused",
                !vcs_node_reproduce_pq_sign(args[0], args[1], args[2],
                    sizeof(a.bytes), args[3]));
        }
    }
    memcpy(a.bytes, wire, VCS_NODE_REPRO_PQ_WIRE_BYTES);
    NR_CHECK("PQ verify output aliases wire",
        !vcs_node_reproduce_pq_verify(a.bytes, VCS_NODE_REPRO_PQ_WIRE_BYTES,
            NULL, &a.proof));
    NR_CHECK("PQ verify pin aliases wire",
        !vcs_node_reproduce_pq_verify(a.bytes, VCS_NODE_REPRO_PQ_WIRE_BYTES,
            a.bytes + 96, &b.proof));
    NR_CHECK("PQ verify output aliases pin",
        !vcs_node_reproduce_pq_verify(a.bytes, VCS_NODE_REPRO_PQ_WIRE_BYTES,
            b.bytes, &b.proof));
    NR_CHECK("PQ binary aliases wire",
        !vcs_node_reproduce_pq_matches_binary(a.bytes,
            VCS_NODE_REPRO_PQ_WIRE_BYTES, NULL, a.bytes, 3));
    NR_CHECK("PQ binary aliases pin",
        !vcs_node_reproduce_pq_matches_binary(a.bytes,
            VCS_NODE_REPRO_PQ_WIRE_BYTES, b.bytes, b.bytes, 3));
    NR_CHECK("PQ match pin aliases wire",
        !vcs_node_reproduce_pq_matches_binary(a.bytes,
            VCS_NODE_REPRO_PQ_WIRE_BYTES, a.bytes, b.bytes, 3));
    size_t n = 77;
    /* Put proof in the unused capacity beyond the actual wire write. */
    b.tail.proof = *p;
    NR_CHECK("PQ sign checks full output capacity",
        !vcs_node_reproduce_pq_sign(&b.tail.proof, sk, b.bytes,
            sizeof(b.bytes), &n) && n == 77);
    NR_CHECK("PQ sign checks length in unused output capacity",
        !vcs_node_reproduce_pq_sign(p, sk, b.bytes,
            sizeof(b.bytes), &b.tail.length));
    NR_CHECK("PQ sign checks key in unused output capacity",
        !vcs_node_reproduce_pq_sign(p, b.tail.sk, b.bytes,
            sizeof(b.bytes), &n));
    const void *wrap = (const void *)(UINTPTR_MAX - 1u);
    NR_CHECK("PQ wrapped proof refused",
        !vcs_node_reproduce_pq_sign(wrap, sk, c.bytes, sizeof(c.bytes), &n));
    NR_CHECK("PQ wrapped key refused",
        !vcs_node_reproduce_pq_sign(p, wrap, c.bytes, sizeof(c.bytes), &n));
    NR_CHECK("PQ wrapped output refused",
        !vcs_node_reproduce_pq_sign(p, sk, (void *)wrap, sizeof(c.bytes), &n));
    NR_CHECK("PQ wrapped length refused",
        !vcs_node_reproduce_pq_sign(p, sk, c.bytes, sizeof(c.bytes), (void *)wrap));
    NR_CHECK("PQ wrapped wire refused",
        !vcs_node_reproduce_pq_verify(wrap, VCS_NODE_REPRO_PQ_WIRE_BYTES,
            NULL, &b.proof));
    NR_CHECK("PQ wrapped pin refused",
        !vcs_node_reproduce_pq_verify(wire, VCS_NODE_REPRO_PQ_WIRE_BYTES,
            wrap, &b.proof));
    NR_CHECK("PQ wrapped decoded output refused",
        !vcs_node_reproduce_pq_verify(wire, VCS_NODE_REPRO_PQ_WIRE_BYTES,
            NULL, (void *)wrap));
    NR_CHECK("PQ wrapped binary refused",
        !vcs_node_reproduce_pq_matches_binary(wire,
            VCS_NODE_REPRO_PQ_WIRE_BYTES, NULL, wrap, 3));
    return failures;
}

static int nr_pq_invalid_tests(const struct vcs_node_reproduce_pq *p,
                               uint8_t sk[96])
{
    int failures = 0;
    uint8_t wire[VCS_NODE_REPRO_PQ_WIRE_BYTES];
    const char *tags[] = {"", "bad tag", "bad/tag", "bad:tag", "bad\x80"};
    const char *triples[] = {"", "linux", "-linux", "linux-", "x--linux",
                            "X-linux", "x-linux.gnu", "x/linux-gnu"};
    for (size_t i = 0; i < sizeof(tags) / sizeof(tags[0]); ++i) {
        struct vcs_node_reproduce_pq bad = *p;
        memset(bad.release_tag, 0, sizeof(bad.release_tag));
        memcpy(bad.release_tag, tags[i], strlen(tags[i]));
        size_t n = 77;
        NR_CHECK("PQ invalid release refused",
            !vcs_node_reproduce_pq_sign(&bad, sk, wire, sizeof(wire), &n) && n == 77);
    }
    for (size_t i = 0; i < sizeof(triples) / sizeof(triples[0]); ++i) {
        struct vcs_node_reproduce_pq bad = *p;
        memset(bad.target_triple, 0, sizeof(bad.target_triple));
        memcpy(bad.target_triple, triples[i], strlen(triples[i]));
        size_t n = 77;
        NR_CHECK("PQ invalid triple refused",
            !vcs_node_reproduce_pq_sign(&bad, sk, wire, sizeof(wire), &n));
    }
    for (unsigned i = 0; i < 6; ++i) {
        struct vcs_node_reproduce_pq bad = *p;
        size_t n = 77;
        if (i == 0) bad.binary_bytes = 0;
        if (i == 1) memcpy(bad.builder_pk, bad.reproducer_pk, 48);
        if (i == 2) memset(bad.release_tag, 'a', sizeof(bad.release_tag));
        if (i == 3) bad.release_tag[31] = 'a';
        if (i == 4) memset(bad.target_triple, 'a', sizeof(bad.target_triple));
        if (i == 5) bad.target_triple[63] = 'a';
        NR_CHECK("PQ invalid metadata refused",
            !vcs_node_reproduce_pq_sign(&bad, sk, wire, sizeof(wire), &n));
    }
    return failures;
}

static int nr_pq_verify_tests(const struct vcs_node_reproduce_pq *p,
                             const uint8_t *wire, size_t n)
{
    int failures = 0;
    struct vcs_node_reproduce_pq decoded;
    uint8_t wrong_pin[48] = {0};
    NR_CHECK("PQ canonical little endian layout",
        wire[192] == 8 && wire[199] == 1 && wire[200] == 3 &&
        wire[208] == 0xef && wire[211] == 0x89);
    NR_CHECK("PQ verify with signer pin",
        vcs_node_reproduce_pq_verify(wire, n, p->reproducer_pk, &decoded) &&
        memcmp(p, &decoded, sizeof(*p)) == 0);
    NR_CHECK("PQ verify without pin",
        vcs_node_reproduce_pq_verify(wire, n, NULL, &decoded));
    NR_CHECK("PQ wrong pin refused",
        !vcs_node_reproduce_pq_verify(wire, n, wrong_pin, &decoded));
    NR_CHECK("PQ binary match",
        vcs_node_reproduce_pq_matches_binary(wire, n, p->reproducer_pk,
            (const uint8_t *)"abc", 3));
    NR_CHECK("PQ binary mismatch and size mismatch",
        !vcs_node_reproduce_pq_matches_binary(wire, n, NULL,
            (const uint8_t *)"abd", 3) &&
        !vcs_node_reproduce_pq_matches_binary(wire, n, NULL,
            (const uint8_t *)"abc", 2));
    NR_CHECK("PQ domain separation",
        !zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            "z23.commons.node_reproduce.pq.v2", wire, 308,
            p->reproducer_pk, 48, wire + 308, 16224));
    return failures;
}

static int nr_pq_null_tests(const struct vcs_node_reproduce_pq *p,
                           const uint8_t sk[96], const uint8_t *wire, size_t n)
{
    int failures = 0;
    struct vcs_node_reproduce_pq decoded;
    uint8_t copy[VCS_NODE_REPRO_PQ_WIRE_BYTES + 1];
    NR_CHECK("PQ null arguments refused",
        !vcs_node_reproduce_pq_sign(NULL, sk, copy, sizeof(copy), &n) &&
        !vcs_node_reproduce_pq_sign(p, NULL, copy, sizeof(copy), &n) &&
        !vcs_node_reproduce_pq_sign(p, sk, NULL, sizeof(copy), &n) &&
        !vcs_node_reproduce_pq_sign(p, sk, copy, sizeof(copy), NULL) &&
        !vcs_node_reproduce_pq_verify(NULL, n, NULL, &decoded) &&
        !vcs_node_reproduce_pq_verify(wire, n, NULL, NULL) &&
        !vcs_node_reproduce_pq_matches_binary(wire, n, NULL, NULL, 3));
    return failures;
}

static int t_node_reproduce_pq(void)
{
    int failures = 0;
    uint8_t sk[96] = {0}, counter = 1;
    struct vcs_node_reproduce_pq p = {0}, decoded;
    uint8_t wire[VCS_NODE_REPRO_PQ_WIRE_BYTES + 1];
    uint8_t copy[sizeof(wire)];
    size_t n = 77;
    bool keyed = zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, nr_pq_random,
        &counter, p.reproducer_pk, 48, sk, sizeof(sk)) == ZCL_SLHDSA_OK;
    NR_CHECK("PQ SHAKE-192s fixture keygen", keyed);
    if (!keyed) { memory_cleanse(sk, sizeof(sk)); return failures; }
    memset(p.source_tree_root, 0x11, 32);
    memset(p.toolchain_root, 0x22, 32);
    memset(p.builder_pk, 0x33, 48);
    p.reproduced_at_unix = UINT64_C(0x0102030405060708);
    p.binary_bytes = 3;
    p.repro_flags = UINT32_C(0x89abcdef);
    memcpy(p.release_tag, "v1.2_RC-3", 10);
    memcpy(p.target_triple, "x86_64-linux-gnu", 17);
    zcl_sha3_256((const uint8_t *)"abc", 3, p.binary_sha3);
    memset(wire, 0x5a, sizeof(wire));
    bool signed_ok = vcs_node_reproduce_pq_sign(&p, sk, wire, sizeof(wire), &n);
    NR_CHECK("PQ sign exact signature length and untouched tail",
        signed_ok && n == VCS_NODE_REPRO_PQ_WIRE_BYTES && wire[n] == 0x5a);
    if (!signed_ok) { memory_cleanse(sk, sizeof(sk)); return failures; }
    failures += nr_pq_verify_tests(&p, wire, n);
    const size_t offsets[] = {0,32,64,96,144,192,200,208,212,244,308,16531};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        memcpy(copy, wire, sizeof(copy));
        copy[offsets[i]] ^= 1;
        memset(&decoded, 0x5a, sizeof(decoded));
        struct vcs_node_reproduce_pq before = decoded;
        NR_CHECK("PQ tampering rejected without output mutation",
            !vcs_node_reproduce_pq_verify(copy, n, NULL, &decoded) &&
            memcmp(&before, &decoded, sizeof(decoded)) == 0);
    }
    NR_CHECK("PQ truncated and trailing wire refused",
        !vcs_node_reproduce_pq_verify(wire, n - 1, NULL, &decoded) &&
        !vcs_node_reproduce_pq_verify(wire, n + 1, NULL, &decoded));
    failures += nr_pq_null_tests(&p, sk, wire, n);
    NR_CHECK("PQ short output unchanged",
        !vcs_node_reproduce_pq_sign(&p, sk, copy, n - 1, &n) &&
        n == VCS_NODE_REPRO_PQ_WIRE_BYTES);
    failures += nr_pq_invalid_tests(&p, sk);
    failures += nr_pq_alias_tests(&p, sk, wire);
    p.reproducer_pk[0] ^= 1;
    memset(copy, 0x5a, sizeof(copy));
    NR_CHECK("PQ mismatched secret key self-verification refuses publication",
        !vcs_node_reproduce_pq_sign(&p, sk, copy, sizeof(copy), &n) &&
        copy[0] == 0x5a && copy[sizeof(copy) - 1] == 0x5a);
    memory_cleanse(sk, sizeof(sk));
    return failures;
}

int test_node_reproduce(void)
{
    int failures = 0;
    printf("=== node_reproduce ===\n");
    failures += t_refuses_self_referential_compare();
    failures += t_partial_is_not_success();
    failures += t_mismatch_is_diagnosed();
    failures += t_rows_and_empty();
    failures += t_codec_roundtrip();
    failures += t_codec_rejections();
    failures += t_names_are_total();
    failures += t_node_reproduce_pq();
    failures += t_reproduce_receipt_format();
    failures += t_reproduce_refusals();
    failures += t_reproduce_build_failures();
    failures += t_reproduce_release_profile();
    printf("=== node_reproduce: %d failures ===\n", failures);
    return failures;
}
