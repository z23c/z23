/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: --selftest for check-hotswap-service-islands
 * (gate_hotswap_service_islands.c). The shell original carried no selftest,
 * so this covers clean, dirty and capacity boundary cases. It builds a fixture
 * tree under build/ in the working tree (never a shared temp
 * directory): a multi-line HOTSWAP_SERVICE manifest row with a frozen
 * contract header, a probe-case file with exactly one resident case, and a
 * HOTSHADOW_OWNER row whose static shell routes to the fixture service. The
 * clean tree must pass (exit 0); adding a forbidden sqlite3_ call to the
 * island source must fail (exit 1). Removed afterwards.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "lintc.h"
#include "gate_hotswap_service_islands_priv.h"

int hsi_check(const char *manifest, const char *probes, const char *shadow,
              int fixture_mode, FILE *out);

enum { HS_PATH = 1024, HS_TEXT = 4096 };

static const char k_hs_src_rel[] = "engine/services/src/fixture_svc.c";
static const char k_hs_hdr_rel[] = "engine/services/src/fixture_svc.h";
static const char k_hs_shell_rel[] = "engine/services/src/fixture_shell.c";

static int hs_put(const char *root, const char *rel, const char *text)
{
    char path[HS_PATH];
    if (ovf(snprintf(path, sizeof path, "%s/%s", root, rel), sizeof path))
        return 2;
    return csr_write(path, text);
}

static int hs_write_common(const char *root)
{
    char d[HS_PATH];
    if (ovf(snprintf(d, sizeof d, "%s/engine/services/src", root), sizeof d))
        return 2;
    int rc = csr_mkdirs(d);
    if (rc)
        return rc;
    rc = hs_put(root, "manifest.def",
                "HOTSWAP_SERVICE(\n"
                "  \"svc_fixture\",\n"
                "  \"engine/services/src/fixture_svc.c\",\n"
                "  \"-\",\n"
                "  \"engine/services/src/fixture_svc.h\",\n"
                "  \"zcl_host_open zcl_host_read\",\n"
                "  \"abi111\", \"sch111\", \"wir111\", \"kat111\",\n"
                "  \"probe_leaf\")\n");
    if (rc)
        return rc;
    rc = hs_put(root, "probe_cases.def",
                "/* fixture probe cases */\n"
                "\"probe_leaf\",\n");
    if (rc)
        return rc;
    rc = hs_put(root, "shadow_owners.def",
                "HOTSHADOW_OWNER(\"engine/services/src/fixture_shell.c\",\n"
                "  \"engine/services/src/fixture_svc.c\")\n");
    if (rc)
        return rc;
    rc = hs_put(root, k_hs_hdr_rel,
                "/* fixture contract: frozen fingerprints */\n"
                "static const char *k_abi = \"abi111\";\n"
                "static const char *k_schema = \"sch111\";\n"
                "static const char *k_wire = \"wir111\";\n"
                "static const char *k_kat = \"kat111\";\n");
    if (rc)
        return rc;
    return hs_put(root, k_hs_shell_rel,
                  "/* fixture static authority shell (not scanned) */\n"
                  "int fixture_shell_main(void) { return 0; }\n");
}

#define HS_SRC_HEAD \
    "#include \"fixture_svc.h\"\n" \
    "static const char *k_note = \"pure island\";\n" \
    "int svc_fixture_entry(int x)\n" \
    "{\n" \
    "    return zcl_host_open(x) + zcl_host_read(x);\n" \
    "}\n" \
    "int svc_dirty(void)\n" \
    "{\n"

static int hs_write_source(const char *root, int dirty)
{
    return hs_put(root, k_hs_src_rel,
                  dirty ? HS_SRC_HEAD "    return (int)sqlite3_open(0);\n}\n"
                        : HS_SRC_HEAD "    return 0;\n}\n");
}

static int hs_fixture_root(char *out, size_t cap)
{
    char cwd[HS_PATH];
    if (!getcwd(cwd, sizeof cwd))
        return die("z23-lint: getcwd failed for selftest scratch\n", "");
    if (ovf(snprintf(out, cap, "%s/build/z23-lint-hotswap-islands.XXXXXX",
                     cwd), cap))
        return 2;
    if (!mkdtemp(out))
        return die("z23-lint: mkdtemp failed for selftest scratch\n", "");
    return 0;
}

enum hs_case { HS_CLEAN, HS_DIRTY, HS_NUL };

static int hs_write_nul_probe(const char *path)
{
    static const char bytes[] = "\"probe_leaf\",\n\0\"probe_leaf\",\n";
    FILE *f = fopen(path, "wb");
    if (!f)
        return 2;
    size_t n = fwrite(bytes, 1, sizeof bytes - 1, f);
    return fclose(f) || n != sizeof bytes - 1 ? 2 : 0;
}

/* Runs one case; returns 0 when the gate answered the way the case expects. */
static int hs_run_case(const char *root, enum hs_case which, int want)
{
    int rc = hs_write_common(root);
    if (rc)
        return rc;
    rc = hs_write_source(root, which == HS_DIRTY);
    if (rc)
        return rc;
    char man[HS_PATH], probes[HS_PATH], shadow[HS_PATH];
    if (ovf(snprintf(man, sizeof man, "%s/manifest.def", root), sizeof man) ||
        ovf(snprintf(probes, sizeof probes, "%s/probe_cases.def", root),
            sizeof probes) ||
        ovf(snprintf(shadow, sizeof shadow, "%s/shadow_owners.def", root),
            sizeof shadow))
        return 2;
    if (which == HS_NUL && hs_write_nul_probe(probes))
        return 2;
    FILE *sink = lintc_tmpfile();
    if (!sink)
        return die("z23-lint: tmpfile failed\n", "");
    char cwd[HS_PATH];
    if (!getcwd(cwd, sizeof cwd) || chdir(root))
        return die("z23-lint: chdir to selftest scratch failed\n", "");
    int got = hsi_check(man, probes, shadow, 0, sink);
    if (chdir(cwd))
        return die("z23-lint: chdir back failed\n", "");
    if (got != want) {
        char sb[2048];
        rewind(sink);
        size_t k = fread(sb, 1, sizeof sb - 1, sink);
        sb[k] = 0;
        fputs(sb, stderr);
    }
    fclose(sink);
    static const char *const names[] = {
        "clean fixture passes", "sqlite3_ call in the island fails",
        "embedded NUL cannot hide a duplicate probe"
    };
    const char *name = names[which];
    if (got != want) {
        fprintf(stderr,
                "check_hotswap_service_islands selftest: %s: want rc=%d "
                "got rc=%d\n", name, want, got);
        return 1;
    }
    printf("  selftest ok: %s (rc=%d)\n", name, got);
    return 0;
}

/* Exercise the real gate across both former limits (128 rows, 512 keys).
 * The penultimate row can repeat the first id and TU, with a separate repeated
 * probe line. Two occurrences on the same line still count only once. */
static int hs_wide_rows(FILE *man, FILE *probes, int count, int duplicate)
{
    for (int i = 0; i < count; i++) {
        int key = duplicate && i == count - 2 ? 0 : i;
        char src[HS_PATH];
        if (ovf(snprintf(src, sizeof src, "engine/services/src/wide%d.c", key),
                sizeof src))
            return 2;
        if (!duplicate && count == HSI_ROWS && csr_write(src, "/* pure */\n"))
            return 2;
        if (fprintf(man, "HOTSWAP_SERVICE(\"id%d\", \"%s\", \"-\", \"%s\", "
                         "\"-\", \"abi111\", \"sch111\", \"wir111\", "
                         "\"kat111\", \"probe%d\")\n", key, src, k_hs_hdr_rel,
                    i) < 0 ||
            fprintf(probes, "\"probe%d\", \"probe%d\",\n", i, i) < 0)
            return 2;
    }
    return duplicate && fputs("\"probe0\",\n", probes) == EOF ? 2 : 0;
}

static int hs_wide_write(int count, int duplicate)
{
    FILE *man = fopen("manifest.def", "w");
    FILE *probes = fopen("probe_cases.def", "w");
    int rc = man && probes ? hs_wide_rows(man, probes, count, duplicate) : 2;
    if (man && fclose(man))
        rc = 2;
    if (probes && fclose(probes))
        rc = 2;
    return rc;
}

static int hs_wide_case(int count, int duplicate, int want)
{
    if (hs_wide_write(count, duplicate))
        return 2;
    FILE *sink = lintc_tmpfile();
    if (!sink)
        return 2;
    int got = hsi_check("manifest.def", "probe_cases.def", "shadow_owners.def",
                        0, sink);
    char result[HS_TEXT];
    rewind(sink);
    result[fread(result, 1, sizeof result - 1, sink)] = '\0';
    fclose(sink);
    if (got != want || (duplicate &&
        (!strstr(result, "empty or duplicate service id") ||
         !strstr(result, "translation unit belongs to two services") ||
         !strstr(result, "probe 'probe0' resolves to 2 resident cases")))) {
        fprintf(stderr, "wide islands: rows=%d duplicate=%d want=%d got=%d\n%s",
                count, duplicate, want, got, result);
        return 1;
    }
    return 0;
}

static int hs_wide(const char *root)
{
    static_assert(HSI_ROWS >= 4096);
    char shadow[HS_TEXT], cwd[HS_PATH];
    if (ovf(snprintf(shadow, sizeof shadow,
                     "HOTSHADOW_OWNER(\"%s\", \"engine/services/src/wide%d.c\")\n",
                     k_hs_shell_rel, HSI_ROWS - 1), sizeof shadow) ||
        hs_put(root, "shadow_owners.def", shadow) ||
        !getcwd(cwd, sizeof cwd) || chdir(root))
        return 2;
    int bad = hs_wide_case(HSI_ROWS, 0, 0) ||
              hs_wide_case(HSI_ROWS, 1, 1) ||
              hs_wide_case(HSI_ROWS + 1, 0, 2);
    if (chdir(cwd))
        return 2;
    if (!bad)
        printf("  selftest ok: %d islands, late duplicates and overflow\n",
               HSI_ROWS);
    return bad;
}

int check_hotswap_service_islands_selftest(void)
{
    char root[HS_PATH];
    int rc = hs_fixture_root(root, sizeof root);
    if (rc)
        return rc;
    int bad = hs_run_case(root, HS_CLEAN, 0) != 0;
    bad |= hs_run_case(root, HS_DIRTY, 1) != 0;
    bad |= hs_run_case(root, HS_NUL, 2) != 0;
    bad |= hs_wide(root) != 0;
    rap_rm_rf(root);
    if (bad)
        fputs("FAIL: check_hotswap_service_islands selftest\n", stderr);
    return st_ok(bad, "check_hotswap_service_islands selftest: OK\n");
}
