/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Exact host-platform tests for the C23 Commons toolchain descriptor helpers.
 * Darwin additionally exercises the archive normalizer against valid, empty,
 * malformed, and truncated synthetic archives so package receipts never bind
 * a fail-open normalization result. */

#include "test/test_core.h"

#include "platform/toolchain.h"
#include "platform/directory_compat.h"
#include "platform/host_admit.h"
#include "platform/path_replace.h"
#include "platform/temp_directory.h"
#include "platform/private_directory.h"
#include <errno.h>
#ifdef _WIN32
#include <windows.h>
#endif

#include <stdio.h>
#include <string.h>

#if defined(__APPLE__)
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define PT_CHECK(name, expr) do {                                      \
    printf("platform_toolchain: %s... ", (name));                     \
    if (expr) printf("OK\n");                                        \
    else { printf("FAIL\n"); failures++; }                           \
} while (0)

#if defined(__linux__)
/* Records which link tools the descriptor capture asks the driver about,
 * so the tests below can prove the linker byte-identity class is probed —
 * and that a failed probe refuses the capture instead of dropping the
 * class from the preimage. */
struct pt_query_log {
    int ld_queries;
    int collect2_queries;
    int lto1_queries;
    bool fail_ld;
};

static bool pt_query_stub(void *ctx, const char *const argv[],
                          char *out, size_t cap)
{
    struct pt_query_log *log = ctx;
    const char *arg = argv[1];
    static const char prog_prefix[] = "-print-prog-name=";
    static const char file_prefix[] = "-print-file-name=";
    if (strncmp(arg, prog_prefix, sizeof(prog_prefix) - 1) == 0) {
        const char *prog = arg + sizeof(prog_prefix) - 1;
        if (strcmp(prog, "ld") == 0) {
            log->ld_queries++;
            if (log->fail_ld)
                return false;
        } else if (strcmp(prog, "collect2") == 0) {
            log->collect2_queries++;
        } else if (strcmp(prog, "lto1") == 0) {
            log->lto1_queries++;
        }
        int n = snprintf(out, cap, "/stub/%s", prog);
        return n > 0 && (size_t)n < cap;
    }
    if (strncmp(arg, file_prefix, sizeof(file_prefix) - 1) == 0) {
        int n = snprintf(out, cap, "/stub/%s",
                         arg + sizeof(file_prefix) - 1);
        return n > 0 && (size_t)n < cap;
    }
    if (strcmp(arg, "-print-libgcc-file-name") == 0) {
        int n = snprintf(out, cap, "%s", "/stub/libgcc.a");
        return n > 0 && (size_t)n < cap;
    }
    int n = snprintf(out, cap, "%s", "stub-version");
    return n > 0 && (size_t)n < cap;
}

static int pt_link_probe_checks(void)
{
    int failures = 0;
    struct pt_query_log log = {0};
    struct platform_toolchain_descriptor desc;
    PT_CHECK("descriptor capture probes the driver for its linker",
             platform_toolchain_capture_descriptor(
                 pt_query_stub, &log, &desc) &&
             log.ld_queries > 0);
    PT_CHECK("descriptor capture probes the link driver and LTO backend",
             log.collect2_queries > 0 && log.lto1_queries > 0);
    PT_CHECK("descriptor capture reports the full link tool set",
             desc.link_file_count == ZCL_TOOLCHAIN_LINK_COUNT &&
             strcmp(desc.link_files[0], "/stub/collect2") == 0 &&
             strcmp(desc.link_files[1], "/stub/lto1") == 0 &&
             strcmp(desc.link_files[2], "/stub/ld") == 0);
    struct pt_query_log failing = { .fail_ld = true };
    PT_CHECK("descriptor capture refuses an unanswerable linker probe",
             !platform_toolchain_capture_descriptor(
                 pt_query_stub, &failing, &desc));
    return failures;
}
#endif

#if defined(__APPLE__)
static bool pt_write_all(int fd, const void *data, size_t len)
{
    const unsigned char *p = data;
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n <= 0)
            return false;
        written += (size_t)n;
    }
    return true;
}

static bool pt_rewrite(const char *path, const void *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0)
        return false;
    bool ok = pt_write_all(fd, data, len);
    if (close(fd) != 0)
        ok = false;
    return ok;
}

static bool pt_read_exact(const char *path, void *data, size_t len)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return false;
    unsigned char *p = data;
    size_t total = 0;
    while (total < len) {
        ssize_t n = read(fd, p + total, len - total);
        if (n <= 0) {
            close(fd);
            return false;
        }
        total += (size_t)n;
    }
    unsigned char extra;
    bool ok = read(fd, &extra, 1) == 0;
    if (close(fd) != 0)
        ok = false;
    return ok;
}

static size_t pt_archive_fixture(unsigned char out[72])
{
    memset(out, ' ', 72);
    memcpy(out, "!<arch>\n", 8);
    memcpy(out + 8, "object.o/", 9);
    memcpy(out + 8 + 16, "1234567890  ", 12);
    memcpy(out + 8 + 28, "501   ", 6);
    memcpy(out + 8 + 34, "20    ", 6);
    memcpy(out + 8 + 40, "100755  ", 8);
    memcpy(out + 8 + 48, "3         ", 10);
    memcpy(out + 8 + 58, "`\n", 2);
    memcpy(out + 68, "abc\n", 4);
    return 72;
}

static int pt_darwin_archive_normalize_checks(const char *path)
{
    int failures = 0;
    unsigned char normalized[72];
    unsigned char normalized_twice[72];
    PT_CHECK("Darwin valid archive normalizes",
             platform_toolchain_normalize_archive(path));
    bool first_read = pt_read_exact(path, normalized,
                                    sizeof(normalized));
    PT_CHECK("Darwin normalized archive remains exact-sized", first_read);
    PT_CHECK("Darwin archive date is normalized",
             first_read &&
             memcmp(normalized + 8 + 16, "0           ", 12) == 0);
    PT_CHECK("Darwin archive mode is normalized",
             first_read &&
             memcmp(normalized + 8 + 40, "100644  ", 8) == 0);
    PT_CHECK("Darwin archive payload remains byte-identical",
             first_read && memcmp(normalized + 68, "abc\n", 4) == 0);
    PT_CHECK("Darwin archive normalization is idempotent",
             platform_toolchain_normalize_archive(path) &&
             pt_read_exact(path, normalized_twice,
                           sizeof(normalized_twice)) &&
             memcmp(normalized, normalized_twice,
                    sizeof(normalized)) == 0);
    return failures;
}

static int pt_darwin_archive_malformed_checks(const char *path,
                                              const unsigned char *fixture)
{
    int failures = 0;
    unsigned char malformed[72];
    memcpy(malformed, fixture, sizeof(malformed));
    malformed[8 + 58] = '!';
    PT_CHECK("Darwin malformed member header fails closed",
             pt_rewrite(path, malformed, sizeof(malformed)) &&
             !platform_toolchain_normalize_archive(path));

    memcpy(malformed, fixture, sizeof(malformed));
    malformed[8 + 48] = 'x';
    PT_CHECK("Darwin non-decimal member size fails closed",
             pt_rewrite(path, malformed, sizeof(malformed)) &&
             !platform_toolchain_normalize_archive(path));

    PT_CHECK("Darwin truncated member payload fails closed",
             pt_rewrite(path, fixture, sizeof(malformed) - 1) &&
             !platform_toolchain_normalize_archive(path));
    PT_CHECK("Darwin empty archive is valid",
             pt_rewrite(path, fixture, 8) &&
             platform_toolchain_normalize_archive(path));
    PT_CHECK("Darwin bad archive magic fails closed",
             pt_rewrite(path, "!<bad>\nX", 8) &&
             !platform_toolchain_normalize_archive(path));
    return failures;
}

static int pt_darwin_archive_object_time_checks(const char *path)
{
    int failures = 0;
    PT_CHECK("Darwin archive object fixture rewrites",
             pt_rewrite(path, "object", 6));
    struct timespec times[2] = {{123, 0}, {456, 0}};
    PT_CHECK("Darwin archive object fixture gets nonzero times",
             utimensat(AT_FDCWD, path, times, 0) == 0);
    const char *objects[] = {path};
    PT_CHECK("Darwin archive object times normalize",
             platform_toolchain_prepare_archive_objects(objects, 1));
    struct stat st;
    PT_CHECK("Darwin archive object times become epoch zero",
             stat(path, &st) == 0 &&
             st.st_atimespec.tv_sec == 0 &&
             st.st_mtimespec.tv_sec == 0);
    const char *bad_objects[] = {NULL};
    PT_CHECK("Darwin NULL archive object fails closed",
             !platform_toolchain_prepare_archive_objects(
                 bad_objects, 1));
    PT_CHECK("Darwin empty archive object set is valid",
             platform_toolchain_prepare_archive_objects(NULL, 0));
    return failures;
}

static int pt_darwin_archive_checks(void)
{
    int failures = 0;
    unsigned char fixture[72];
    size_t fixture_len = pt_archive_fixture(fixture);
    (void)mkdir("test-tmp", 0700);
    char path[] = "test-tmp/platform_toolchain_archive_XXXXXX";
    int fd = mkstemp(path);
    bool temp_ok = fd >= 0;
    if (temp_ok) {
        temp_ok = pt_write_all(fd, fixture, fixture_len) && close(fd) == 0;
        fd = -1;
    }
    PT_CHECK("Darwin archive fixture created", temp_ok);
    if (temp_ok) {
        failures += pt_darwin_archive_normalize_checks(path);
        failures += pt_darwin_archive_malformed_checks(path, fixture);
        failures += pt_darwin_archive_object_time_checks(path);
        unlink(path);
    }
    if (fd >= 0)
        close(fd);
    return failures;
}
#endif

static int pt_check_toolchain_argument_guards(char *target, size_t target_cap,
                                              char *arch, size_t arch_cap)
{
    int failures = 0;
    PT_CHECK("canonical target rejects NULL output",
             !platform_toolchain_canonical_target(NULL, target_cap));
    PT_CHECK("canonical target rejects zero capacity",
             !platform_toolchain_canonical_target(target, 0));
    PT_CHECK("canonical target rejects truncation",
             !platform_toolchain_canonical_target(target, 2));
    PT_CHECK("canonical target resolves",
             platform_toolchain_canonical_target(target, target_cap));
    PT_CHECK("architecture flag resolves",
             platform_toolchain_architecture_flag(arch, arch_cap));
    PT_CHECK("architecture flag rejects NULL output",
             !platform_toolchain_architecture_flag(NULL, arch_cap));
    PT_CHECK("Commons architecture flag rejects NULL output",
             !platform_toolchain_commons_architecture_flag(
                 NULL, arch_cap));
    PT_CHECK("Commons deployment flag rejects NULL output",
             !platform_toolchain_commons_deployment_flag(
                 NULL, arch_cap));
    return failures;
}

#if defined(__APPLE__) && (defined(__arm64__) || defined(__aarch64__))
static int pt_check_darwin_receipt_flags(const char *target, char *arch,
                                         size_t arch_cap)
{
    int failures = 0;
    PT_CHECK("Darwin arm64 target is receipt-stable",
             strcmp(target, "darwin-arm64") == 0);
    PT_CHECK("Darwin arm64 native architecture flag is exact",
             strcmp(arch, "-march=armv8-a") == 0);
    PT_CHECK("Darwin arm64 canonical target string is exact",
             strcmp(platform_toolchain_canonical_target_string(),
                    "darwin-arm64") == 0);
    PT_CHECK("Darwin Commons architecture floor is exact",
             platform_toolchain_commons_architecture_flag(
                 arch, arch_cap) && strcmp(arch, "-march=armv8-a") == 0);
    PT_CHECK("Darwin Commons deployment floor is an executable flag",
             platform_toolchain_commons_deployment_flag(
                 arch, arch_cap) &&
             strcmp(arch, "-mmacosx-version-min=14.0") == 0);
    PT_CHECK("Darwin Commons feature macro is exact",
             strcmp(platform_toolchain_commons_feature_macros(),
                    "-D_DARWIN_C_SOURCE") == 0);
    PT_CHECK("Darwin quick flags bind architecture and deployment floor",
             strcmp(platform_toolchain_commons_flags_quick(),
                    "-std=c23 -O1 -march=armv8-a "
                    "-mmacosx-version-min=14.0 -fno-omit-frame-pointer "
                    "-D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE "
                    "-ffile-prefix-map=SOURCE=. -c;gc=macho1") == 0);
    PT_CHECK("Darwin standard flags bind architecture and deployment floor",
             strcmp(platform_toolchain_commons_flags_standard_base(),
                    "-std=c23 -O1 -march=armv8-a "
                    "-mmacosx-version-min=14.0 -fno-omit-frame-pointer "
                    "-D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE "
                    "-ffile-prefix-map=SOURCE=. -Wall -Wextra -Werror;gc=macho1") == 0);
    PT_CHECK("Darwin sanitizer receipt records ASLR honestly",
             strcmp(platform_toolchain_commons_flags_standard(),
                    "-std=c23 -O1 -march=armv8-a "
                    "-mmacosx-version-min=14.0 -fno-omit-frame-pointer "
                    "-D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE "
                    "-ffile-prefix-map=SOURCE=. -Wall -Wextra -Werror;gc=macho1;"
                    "asan,ubsan=clean;sanitizer_pie=off;sanitizer_aslr=on") == 0);
    PT_CHECK("Darwin archive flags omit unsupported GNU D flag",
             strcmp(platform_toolchain_archive_flags(), "rcs") == 0);
    PT_CHECK("Darwin linker omits GNU start group",
             platform_toolchain_linker_group_start() == NULL);
    PT_CHECK("Darwin linker omits GNU end group",
             platform_toolchain_linker_group_end() == NULL);
    return failures;
}
#elif defined(__linux__)
static int pt_check_linux_receipt_flags(const char *target, char *arch,
                                        size_t arch_cap)
{
    int failures = 0;
    PT_CHECK("Linux target is receipt-stable",
             strcmp(target, "linux-x86_64-v3") == 0);
    PT_CHECK("Linux native architecture flag is exact",
             strcmp(arch, "-march=x86-64-v3") == 0);
    PT_CHECK("Linux canonical target string is exact",
             strcmp(platform_toolchain_canonical_target_string(),
                    "linux-x86_64-v3") == 0);
    PT_CHECK("Linux Commons architecture floor is exact",
             platform_toolchain_commons_architecture_flag(
                 arch, arch_cap) &&
             strcmp(arch, "-march=x86-64 -mtune=generic") == 0);
    PT_CHECK("Linux Commons has no separate deployment flag",
             platform_toolchain_commons_deployment_flag(
                 arch, arch_cap) && arch[0] == '\0');
    PT_CHECK("Linux Commons feature macro set is empty",
             platform_toolchain_commons_feature_macros()[0] == '\0');
    PT_CHECK("Linux quick flags bind the versioned collection policy",
             strcmp(platform_toolchain_commons_flags_quick(),
                    "-std=c23 -O1 -march=x86-64 -mtune=generic "
                    "-fno-omit-frame-pointer -D_POSIX_C_SOURCE=200809L "
                    "-ffile-prefix-map=SOURCE=. -c;gc=elf2") == 0);
    PT_CHECK("Linux standard flags bind the versioned collection policy",
             strcmp(platform_toolchain_commons_flags_standard_base(),
                    "-std=c23 -O1 -march=x86-64 -mtune=generic "
                    "-fno-omit-frame-pointer -D_POSIX_C_SOURCE=200809L "
                    "-ffile-prefix-map=SOURCE=. -Wall -Wextra -Werror;gc=elf2") == 0);
    PT_CHECK("Linux sanitizer receipt records fixed-ASLR execution",
             strcmp(platform_toolchain_commons_flags_standard(),
                    "-std=c23 -O1 -march=x86-64 -mtune=generic "
                    "-fno-omit-frame-pointer -D_POSIX_C_SOURCE=200809L "
                    "-ffile-prefix-map=SOURCE=. -Wall -Wextra -Werror;gc=elf2;"
                    "asan,ubsan=clean;sanitizer_pie=off;sanitizer_aslr=off") == 0);
    PT_CHECK("Linux archive flags request deterministic GNU archives",
             strcmp(platform_toolchain_archive_flags(), "rcsD") == 0);
    PT_CHECK("Linux linker start group is exact",
             strcmp(platform_toolchain_linker_group_start(),
                    "-Wl,--start-group") == 0);
    PT_CHECK("Linux linker end group is exact",
             strcmp(platform_toolchain_linker_group_end(),
                    "-Wl,--end-group") == 0);
    return failures;
}
#else
static int pt_check_portable_receipt_flags(const char *target)
{
    int failures = 0;
    PT_CHECK("other platforms have a nonempty canonical target", target[0] != '\0');
    PT_CHECK("other platforms use portable archive flags",
             strcmp(platform_toolchain_archive_flags(), "rcs") == 0);
    return failures;
}
#endif

static int pt_commons_collection_policy(void)
{
    int failures = 0;
    const struct platform_toolchain_commons_gc *gc = platform_toolchain_commons_gc();
#if defined(__linux__)
    PT_CHECK("ELF collection uses separate function/data input sections",
             gc && gc->compile_count == 2u &&
             strcmp(gc->compile_flags[0], "-ffunction-sections") == 0 &&
             strcmp(gc->compile_flags[1], "-fdata-sections") == 0);
    PT_CHECK("ELF collection uses the GNU-compatible final link flag",
             gc && strcmp(gc->link_flag, "-Wl,--gc-sections") == 0);
#elif defined(__APPLE__)
    PT_CHECK("Mach-O collection preserves native atoms and eliminates common data",
             gc && gc->compile_count == 1u &&
             strcmp(gc->compile_flags[0], "-fno-common") == 0);
    PT_CHECK("Mach-O collection uses Apple final dead stripping",
             gc && strcmp(gc->link_flag, "-Wl,-dead_strip") == 0);
#else
    PT_CHECK("unsupported package platforms have no collection policy", gc == NULL);
#endif
#if defined(__linux__) || defined(__APPLE__)
    PT_CHECK("longest sanitizer profile fits the unchanged receipt flags bound",
             strlen(platform_toolchain_commons_flags_standard_base()) +
                 strlen(";asan,ubsan=unavailable;sanitizer_pie=off;sanitizer_aslr=off") <= 255u);
#endif
    return failures;
}

static bool pt_invalid_parameter(void)
{
#ifdef _WIN32
    return errno == EINVAL && GetLastError() == ERROR_INVALID_PARAMETER;
#else
    return errno == EINVAL;
#endif
}

static int pt_directory_invalid_paths(void)
{
    int failures = 0;
    const char *paths[] = {NULL, ""};
    for (size_t i = 0; i < 2; ++i) {
        const char *path = paths[i];
        struct platform_directory_list list = {0}, files = {0};
        PT_CHECK("directory create invalid path",
                 platform_directory_create(path, 0700) == -1 && pt_invalid_parameter());
        PT_CHECK("directory ensure invalid path",
                 !platform_directory_ensure(path, 0700) && pt_invalid_parameter());
        PT_CHECK("directory probe invalid path",
                 platform_directory_probe_real(path) == PLATFORM_DIRECTORY_PROBE_REFUSED && pt_invalid_parameter());
        PT_CHECK("directory list invalid path",
                 !platform_directory_list_real_sorted(path, &list) && pt_invalid_parameter());
        PT_CHECK("regular list invalid path",
                 !platform_directory_list_regular_sorted(path, &list) && pt_invalid_parameter());
        PT_CHECK("children list invalid path",
                 !platform_directory_list_children_sorted(path, &list, &files) && pt_invalid_parameter());
        PT_CHECK("replace invalid source",
                 platform_path_replace(path, "destination") == -1 && pt_invalid_parameter());
        PT_CHECK("replace invalid destination",
                 platform_path_replace("source", path) == -1 && pt_invalid_parameter());
    }
    return failures;
}

static int pt_directory_buffer_bounds(void)
{
    int failures = 0;
    char out[PLATFORM_TEMP_PATH_MAX] = "sentinel";
    PT_CHECK("canonical zero capacity leaves output untouched",
             !platform_directory_canonical_real(".", out, 0) && pt_invalid_parameter());
    PT_CHECK("zero capacity sentinel", strcmp(out, "sentinel") == 0);
    PT_CHECK("canonical NULL output",
             !platform_directory_canonical_real(".", NULL, 1) && pt_invalid_parameter());
    PT_CHECK("canonical empty path",
             !platform_directory_canonical_real("", out, sizeof(out)) && pt_invalid_parameter());
    PT_CHECK("canonical NULL path",
             !platform_directory_canonical_real(NULL, out, sizeof(out)) && pt_invalid_parameter());
    PT_CHECK("canonical one byte refuses", !platform_directory_canonical_real(".", out, 1));
    PT_CHECK("canonical failure preserves terminator", strcmp(out, "sentinel") == 0);
    PT_CHECK("temp zero capacity", !platform_temp_directory_create("bounds-", out, 0) && pt_invalid_parameter());
    PT_CHECK("temp zero capacity sentinel", strcmp(out, "sentinel") == 0);
    PT_CHECK("temp NULL output", !platform_temp_directory_create("bounds-", NULL, 1) && pt_invalid_parameter());
    PT_CHECK("temp NULL prefix", !platform_temp_directory_create(NULL, out, sizeof(out)) && pt_invalid_parameter());
    PT_CHECK("temp invalid prefix clears output", out[0] == '\0');
    PT_CHECK("temp empty prefix", !platform_temp_directory_create("", out, sizeof(out)) && pt_invalid_parameter());
    PT_CHECK("temp NULL root", !platform_temp_directory_create_under(NULL, "bounds-", out, sizeof(out)) && pt_invalid_parameter());
    PT_CHECK("temp empty root", !platform_temp_directory_create_under("", "bounds-", out, sizeof(out)) && pt_invalid_parameter());
    return failures;
}

static int pt_directory_live_bounds(void)
{
    int failures = 0;
    char root[PLATFORM_TEMP_PATH_MAX], out[PLATFORM_TEMP_PATH_MAX] = {0};
    if (!platform_temp_directory_create("z23-bounds-", root, sizeof(root))) return 1;
    PT_CHECK("canonical valid path", platform_directory_canonical_real(root, out, sizeof(out)));
    if (failures) {
        (void)platform_private_directory_remove_empty(root);
        return failures;
    }
    size_t cap = strlen(out) + 1;
    PT_CHECK("canonical exact fit", platform_directory_canonical_real(root, out, cap));
    PT_CHECK("canonical short buffer", !platform_directory_canonical_real(root, out, cap - 1));
    PT_CHECK("temp short buffer clears output", !platform_temp_directory_create_under(root, "bounds-", out, 1) && out[0] == '\0');
    struct platform_directory_list list = {0};
    PT_CHECK("short output leaves no child", platform_directory_list_real_sorted(root, &list));
    PT_CHECK("empty fixture", list.count == 0);
    platform_directory_list_free(&list);
    PT_CHECK("fixture removed", platform_private_directory_remove_empty(root));
    return failures;
}

static int pt_directory_list_arguments(void)
{
    int failures = 0;
    struct platform_directory_entry entry = {0};
    struct platform_directory_list list = {.entries = &entry, .count = 1};
    PT_CHECK("invalid listing clears supplied output",
             !platform_directory_list_regular_sorted(NULL, &list));
    PT_CHECK("listing output cleared", list.entries == NULL && list.count == 0);
    PT_CHECK("NULL directory list", !platform_directory_list_real_sorted(".", NULL) && pt_invalid_parameter());
    PT_CHECK("NULL regular list", !platform_directory_list_regular_sorted(".", NULL) && pt_invalid_parameter());
    PT_CHECK("NULL child list", !platform_directory_list_children_sorted(".", &list, NULL) && pt_invalid_parameter());
    return failures;
}

static int pt_path_replace_live(void)
{
    int failures = 0;
    char root[PLATFORM_TEMP_PATH_MAX], staged[PLATFORM_TEMP_PATH_MAX];
    char destination[PLATFORM_TEMP_PATH_MAX];
    if (!platform_temp_directory_create("z23-replace-", root, sizeof(root))) return 1;
    int a = snprintf(staged, sizeof(staged), "%s/staged", root);
    int b = snprintf(destination, sizeof(destination), "%s/destination", root);
    if (a < 0 || (size_t)a >= sizeof(staged) ||
        b < 0 || (size_t)b >= sizeof(destination)) {
        (void)platform_private_directory_remove_empty(root);
        return 1;
    }
    FILE *f = fopen(staged, "wb");
    if (!f) {
        (void)platform_private_directory_remove_empty(root);
        return 1;
    }
    PT_CHECK("close staged fixture", fclose(f) == 0);
    PT_CHECK("replace valid paths", platform_path_replace(staged, destination) == 0);
    PT_CHECK("replacement exists", remove(destination) == 0);
    (void)remove(staged);
    PT_CHECK("replace fixture removed", platform_private_directory_remove_empty(root));
    return failures;
}

#if !defined(_WIN32)
static int pt_host_admit_edge_checks(const char *root,
                                     struct platform_host_admit_lease *held_a)
{
    int failures = 0;
    const char *prev_env = getenv("ZCL_ADMIT_PARENT_TOKEN");
    char saved_env[128] = {0};
    bool had_env = prev_env != NULL;
    if (had_env)
        (void)snprintf(saved_env, sizeof(saved_env), "%s", prev_env);

    struct platform_host_admit_lease c;
    platform_host_admit_lease_init(&c);

    /* Non-canonical / malformed / out-of-range tokens must NOT inherit. */
    static const char *const bad_tokens[] = {
        "local_build:0", "local_build:000", "local_build:00x",
        "local_build:64", "local_build:000000000000000000000000000000000000"
    };
    for (size_t i = 0; i < sizeof(bad_tokens) / sizeof(bad_tokens[0]); i++) {
        PT_CHECK("set bad token", setenv("ZCL_ADMIT_PARENT_TOKEN", bad_tokens[i], 1) == 0);
        PT_CHECK("malformed token refused when full",
                 !platform_host_admit_try_acquire(
                     root, PLATFORM_HOST_ADMIT_LOCAL_BUILD, 2u, 0, 0, true, &c));
    }

    /* Unheld mode-0400 file and symlink must fail closed (never treated as held). */
    char ro_path[600], sym_path[600];
    if (snprintf(ro_path, sizeof(ro_path), "%s/proof.slot.00.lock", root) < (int)sizeof(ro_path)) {
        FILE *f = fopen(ro_path, "wb");
        PT_CHECK("create ro slot", f != NULL && fclose(f) == 0 && chmod(ro_path, 0400) == 0);
        PT_CHECK("set ro proof token", setenv("ZCL_ADMIT_PARENT_TOKEN", "proof:00", 1) == 0);
        PT_CHECK("ro unheld file never inherits",
                 !platform_host_admit_try_acquire(
                     root, PLATFORM_HOST_ADMIT_PROOF, 1u, 0, 0, true, &c));
        (void)chmod(ro_path, 0600);
        (void)remove(ro_path);
    }
    if (snprintf(sym_path, sizeof(sym_path), "%s/proof.slot.00.lock", root) < (int)sizeof(sym_path)) {
        PT_CHECK("create sym slot", symlink("/nonexistent-z23-admit", sym_path) == 0);
        PT_CHECK("set sym proof token", setenv("ZCL_ADMIT_PARENT_TOKEN", "proof:00", 1) == 0);
        PT_CHECK("symlink never inherits",
                 !platform_host_admit_try_acquire(
                     root, PLATFORM_HOST_ADMIT_PROOF, 1u, 0, 0, true, &c));
        (void)remove(sym_path);
    }

    /* Invalid args & already-acquired lease must fail closed. */
    PT_CHECK("max_slots=0 refused",
             !platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_LOCAL_BUILD, 0u, 0, 0, false, &c));
    PT_CHECK("max_slots=65 refused",
             !platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_LOCAL_BUILD, 65u, 0, 0, false, &c));
    PT_CHECK("re-acquire held lease refused",
             !platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_LOCAL_BUILD, 2u, 0, 0, false, held_a));

    if (had_env)
        (void)setenv("ZCL_ADMIT_PARENT_TOKEN", saved_env, 1);
    else
        (void)unsetenv("ZCL_ADMIT_PARENT_TOKEN");
    return failures;
}
#endif

static int pt_host_admit_checks(void)
{
    int failures = 0;
    char root[512];
    if (!platform_temp_directory_create("z23-admit-", root, sizeof(root)))
        return 1;
    struct platform_host_admit_lease a, b, c, d;
    platform_host_admit_lease_init(&a);
    platform_host_admit_lease_init(&b);
    platform_host_admit_lease_init(&c);
    platform_host_admit_lease_init(&d);

    /* Bounded slot cap enforcement (max_slots=2). */
    PT_CHECK("admit slot 0",
             platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_LOCAL_BUILD, 2u, 0, 0, false, &a));
    PT_CHECK("admit slot 0 token",
             strcmp(a.token, "local_build:00") == 0 && !a.parent_inherited);
    PT_CHECK("admit slot 1",
             platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_LOCAL_BUILD, 2u, 0, 0, false, &b));
    PT_CHECK("admit slot 1 token", strcmp(b.token, "local_build:01") == 0);
    PT_CHECK("admit full refuses nonblocking",
             !platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_LOCAL_BUILD, 2u, 0, 0, false, &c));

    /* Cross-lane isolation: DISTCC_TU has its own independent slots. */
    PT_CHECK("admit distcc lane independent",
             platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_DISTCC_TU, 1u, 0, 0, false, &d));
    PT_CHECK("admit distcc token", strcmp(d.token, "distcc_tu:00") == 0);

    struct platform_host_admit_snapshot snap;
    PT_CHECK("admit snapshot ok", platform_host_admit_snapshot(root, 4u, &snap));
    PT_CHECK("admit snapshot cpus",
             snap.logical_cpus >= 1u && snap.effective_cpus >= 1u);
    PT_CHECK("admit snapshot local_build=2",
             snap.active_slots[PLATFORM_HOST_ADMIT_LOCAL_BUILD] == 2u);
    PT_CHECK("admit snapshot distcc_tu=1",
             snap.active_slots[PLATFORM_HOST_ADMIT_DISTCC_TU] == 1u);
    PT_CHECK("admit snapshot proof=0",
             snap.active_slots[PLATFORM_HOST_ADMIT_PROOF] == 0u);

#if !defined(_WIN32)
    const char *prev_env = getenv("ZCL_ADMIT_PARENT_TOKEN");
    char saved_env[128] = {0};
    bool had_env = prev_env != NULL;
    if (had_env)
        (void)snprintf(saved_env, sizeof(saved_env), "%s", prev_env);

    failures += pt_host_admit_edge_checks(root, &a);

    /* Verified parent-token inheritance prevents nested max_slots=1 deadlock
     * while rejecting forged/wrong-lane/unheld tokens. */
    PT_CHECK("set parent token", setenv("ZCL_ADMIT_PARENT_TOKEN", a.token, 1) == 0);
    PT_CHECK("child inherits held parent slot even when full",
             platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_LOCAL_BUILD, 2u, 0, 0, true, &c));
    PT_CHECK("child marked parent_inherited", c.parent_inherited && c.slot_index == 0u);
    /* Wrong-lane token must not inherit into PROOF lane. */
    struct platform_host_admit_lease p_lease;
    platform_host_admit_lease_init(&p_lease);
    PT_CHECK("wrong lane acquires real proof slot",
             platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_PROOF, 1u, 0, 0, true, &p_lease));
    PT_CHECK("proof lease not inherited", !p_lease.parent_inherited);
    platform_host_admit_release(&p_lease);

    /* Releasing inherited child must NOT release parent slot 0. */
    platform_host_admit_release(&c);
    PT_CHECK("parent slot 0 still held after child release",
             !platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_LOCAL_BUILD, 2u, 0, 0, false, &c));

    /* Release parent slot 0: forged/stale token must NOT inherit anymore. */
    platform_host_admit_release(&a);
    PT_CHECK("stale parent token acquires real slot instead of inheriting",
             platform_host_admit_try_acquire(
                 root, PLATFORM_HOST_ADMIT_LOCAL_BUILD, 2u, 0, 0, true, &c));
    PT_CHECK("stale token not marked parent_inherited", !c.parent_inherited);
    platform_host_admit_release(&c);
    if (had_env)
        (void)setenv("ZCL_ADMIT_PARENT_TOKEN", saved_env, 1);
    else
        (void)unsetenv("ZCL_ADMIT_PARENT_TOKEN");
#else
    platform_host_admit_release(&a);
#endif
    platform_host_admit_release(&b);
    platform_host_admit_release(&d);

    /* Remove created slot files and private directory cleanly. */
    static const char *const cleanup_files[] = {
        "local_build.slot.00.lock", "local_build.slot.01.lock",
        "distcc_tu.slot.00.lock", "proof.slot.00.lock",
    };
    for (size_t i = 0; i < sizeof(cleanup_files) / sizeof(cleanup_files[0]); i++) {
        char p[600];
        if (snprintf(p, sizeof(p), "%s/%s", root, cleanup_files[i]) < (int)sizeof(p))
            (void)remove(p);
    }
    PT_CHECK("admit fixture dir removed",
             platform_private_directory_remove_empty(root));
    return failures;
}

static int test_platform_path_bounds(void)
{
    return pt_directory_invalid_paths() + pt_directory_buffer_bounds() +
           pt_directory_live_bounds() + pt_directory_list_arguments() +
           pt_path_replace_live() + pt_host_admit_checks();
}

int test_platform_toolchain(void)
{
    int failures = 0;
    failures += test_platform_path_bounds();
    char target[ZCL_TOOLCHAIN_TARGET_SIZE];
    char arch[128];

    failures += pt_check_toolchain_argument_guards(
        target, sizeof(target), arch, sizeof(arch));
    failures += pt_commons_collection_policy();
#if defined(__APPLE__) && (defined(__arm64__) || defined(__aarch64__))
    failures += pt_check_darwin_receipt_flags(target, arch, sizeof(arch));
#elif defined(__linux__)
    failures += pt_check_linux_receipt_flags(target, arch, sizeof(arch));
#else
    failures += pt_check_portable_receipt_flags(target);
#endif

    PT_CHECK("descriptor capture rejects NULL query",
             !platform_toolchain_capture_descriptor(NULL, NULL, NULL));

#if defined(__linux__)
    failures += pt_link_probe_checks();
#endif

#if defined(__APPLE__)
    failures += pt_darwin_archive_checks();
#endif

    if (failures == 0)
        printf("=== platform_toolchain tests: ALL PASS ===\n");
    else
        printf("=== platform_toolchain tests: %d FAILURE(S) ===\n", failures);
    return failures;
}
