/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: verify preview RGB identity, CLI publication and failure boundaries. */
#include "test/test_core.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "config/command_catalog.h"
#include "command/app_preview_frame.h"
#include "command/native_command.h"
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"

#include <zlib.h>
#if !defined(_WIN32)
#include <sys/wait.h>
#endif

static const char golden[] =
    "83ebeee2ec839a018488ec798cdb0d303993f1f855d4672bb2507d7882333e6a";
static const char small[] =
    "{\"target\":\"demo\",\"out\":\"frame.png\",\"width\":2,\"height\":2}";

static bool preview_pixels(const uint8_t *png, size_t size)
{
    static const uint8_t header[] = {
        137,80,78,71,13,10,26,10, 0,0,0,13,'I','H','D','R',
        0,0,0,2, 0,0,0,2, 8,2,0,0,0
    };
    static const uint8_t rows[] = {
        0, 0x24,0x48,0x80, 0x24,0x48,0x80,
        0, 0x18,0x20,0x2a, 0x38,0xb0,0x90
    };
    if (size < 57 || memcmp(png, header, sizeof header) ||
        memcmp(png + 37, "IDAT", 4) || memcmp(png + size - 8, "IEND", 4))
        return false;
    size_t length = zcl_read_u32_be(png + 33);
    if (length != size - 57)
        return false;
    uint8_t decoded[sizeof rows];
    uLongf used = sizeof decoded;
    return uncompress(decoded, &used, png + 41, (uLong)length) == Z_OK &&
           used == sizeof rows && !memcmp(decoded, rows, sizeof rows);
}

/* Compare the whole file, including absence of trailing bytes. */
static bool preview_file_equals(const char *path, const void *bytes, size_t size)
{
    uint8_t buffer[256];
    if (size > sizeof buffer)
        return false;
    FILE *file = fopen(path, "rb");
    if (!file)
        return false;
    size_t used = fread(buffer, 1, sizeof buffer, file);
    bool equal = used == size && !memcmp(buffer, bytes, size) &&
                 fgetc(file) == EOF && !ferror(file);
    return fclose(file) == 0 && equal;
}

static bool preview_marker(const char *path)
{
    FILE *file = fopen(path, "wb");
    if (!file)
        return false;
    bool ok = fwrite("keep", 1, 4, file) == 4;
    return fclose(file) == 0 && ok;
}

/* The fixture owns the JSON input. Set allocation hooks only after parsing. */
static int preview_request(const char *input, size_t budget, const char *fault,
                           struct zcl_command_reply *reply)
{
    struct json_value obj = {0};
    zcl_command_reply_init(reply, "zcl.app_preview.v1");
    if (!json_read(&obj, input, strlen(input))) {
        json_free(&obj);
        return 1;
    }
    struct zcl_command_request request = {
        .input = &obj,
        .success_data_budget_provided = budget != SIZE_MAX,
        .success_data_budget = budget
    };
    if (fault)
        zcl_alloc_fault_fail_next(fault);
    zcl_native_handle_app_preview(&request, reply);
    int errors = zcl_alloc_fault_armed_label() != NULL;
    zcl_alloc_fault_clear();
    json_free(&obj);
    return errors;
}

static int preview_expect_failure(const char *input, size_t budget,
                                  const char *fault, const char *code,
                                  bool mutated)
{
    struct zcl_command_reply reply;
    int errors = preview_request(input, budget, fault, &reply);
    errors += reply.exit_code == ZCL_COMMAND_EXIT_OK;
    errors += strcmp(reply.error.code, code) != 0;
    errors += reply.error.mutated != mutated;
    zcl_command_reply_free(&reply);
    return errors;
}

static int preview_cli_pixels(void)
{
    struct zcl_command_reply owner;
    zcl_command_reply_init(&owner, "zcl.app_preview.v1");
    struct app_preview_frame a, b;
    int errors = 1;
    if (!app_preview_render(&owner, 2, 2, &a) ||
        !app_preview_render(&owner, 2, 2, &b))
        goto done;
    errors = strcmp(a.hash, golden) != 0;
    errors += strcmp(a.hash, b.hash) != 0;
    errors += a.widgets != 2;
    errors += a.bytes != b.bytes || memcmp(a.png, b.png, a.bytes) != 0;
    errors += !preview_pixels(a.png, a.bytes);

    const char *args[] = {
        "preview", "--target=demo", "--width=2", "--height=2", "--out=frame.png"
    };
    errors += zcl_native_command_main("app", args, 5, "", 0, CHAIN_MAIN, false)
              != ZCL_COMMAND_EXIT_OK;
    errors += !preview_file_equals("frame.png", a.png, a.bytes);
    errors += preview_expect_failure(small, SIZE_MAX, NULL, "OUTPUT_REFUSED", false);
    errors += !preview_file_equals("frame.png", a.png, a.bytes);
    errors += remove("frame.png") != 0;
done:
    zcl_command_reply_free(&owner);
    return errors;
}

static int preview_success(const char *input, int width, int height, int widgets)
{
    struct zcl_command_reply reply;
    int errors = preview_request(input, SIZE_MAX, NULL, &reply);
    errors += reply.exit_code != ZCL_COMMAND_EXIT_OK;
    errors += !reply.error.mutated;
    errors += reply.data.num_children != 5;
    errors += json_get_int(json_get(&reply.data, "width")) != width;
    errors += json_get_int(json_get(&reply.data, "height")) != height;
    errors += json_get_int(json_get(&reply.data, "widgets_count")) != widgets;
    errors += strcmp(json_get_str(json_get(&reply.data, "png_path")), "frame.png") != 0;
    const char *hash = json_get_str(json_get(&reply.data, "frame_sha3_256"));
    errors += strlen(hash) != 64;
    if (width == 2 && height == 2)
        errors += strcmp(hash, golden) != 0;
    zcl_command_reply_free(&reply);
    errors += remove("frame.png") != 0;
    return errors;
}

static int preview_invalid_inputs(void)
{
    const char *cases[] = {
        "null", "[]", "{}", "{\"target\":\"demo\"}",
        "{\"out\":\"frame.png\"}",
        "{\"target\":1,\"out\":\"frame.png\"}",
        "{\"target\":\"other\",\"out\":\"frame.png\"}",
        "{\"target\":\"demo\",\"out\":17}",
        "{\"target\":\"demo\",\"out\":\"\"}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"extra\":1}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"width\":0}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"height\":-1}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"width\":2049}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"height\":2049}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"width\":\"2\"}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"height\":false}"
    };
    int errors = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i)
        errors += preview_expect_failure(cases[i], SIZE_MAX, NULL, "BAD_INPUT", false);

    /* Exercise handler duplicate detection independently of parser policy. */
    struct json_value obj = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_preview.v1");
    bool ready = json_read(&obj, small, strlen(small)) &&
                 json_push_kv_int(&obj, "width", 2);
    struct zcl_command_request request = {.input = &obj};
    if (ready)
        zcl_native_handle_app_preview(&request, &reply);
    errors += !ready;
    errors += reply.exit_code != ZCL_COMMAND_EXIT_INVALID;
    json_free(&obj);
    zcl_command_reply_free(&reply);
    errors += !platform_private_path_absent("frame.png");
    errors += !platform_private_path_absent("frame.png.aprev-stage");
    return errors;
}

static int preview_allocation_and_budget(void)
{
    const char *labels[] = {"aprev_rgb", "aprev_png", "png_idat", "json_push_kv_key"};
    int errors = preview_expect_failure(small, 1, NULL, "REPLY_FAILED", false);
    errors += !platform_private_path_absent("frame.png");
    errors += !platform_private_path_absent("frame.png.aprev-stage");
    if (!preview_marker("frame.png"))
        return errors + 1;
    for (size_t i = 0; i < sizeof labels / sizeof labels[0]; ++i) {
        const char *code = i == 3 ? "REPLY_FAILED" : "RENDER_FAILED";
        errors += preview_expect_failure(small, SIZE_MAX, labels[i], code, false);
        errors += !preview_file_equals("frame.png", "keep", 4);
        errors += !platform_private_path_absent("frame.png.aprev-stage");
    }
    errors += preview_expect_failure(small, SIZE_MAX, NULL, "OUTPUT_REFUSED", false);
    errors += !preview_file_equals("frame.png", "keep", 4);
    errors += remove("frame.png") != 0;
    return errors;
}

static int preview_collisions(void)
{
    if (!preview_marker("frame.png.aprev-stage"))
        return 1;
    int errors = preview_expect_failure(small, SIZE_MAX, NULL, "OUTPUT_REFUSED", false);
    errors += !preview_file_equals("frame.png.aprev-stage", "keep", 4);
    errors += !platform_private_path_absent("frame.png");
    errors += remove("frame.png.aprev-stage") != 0;

    if (!platform_private_directory_create("frame.png"))
        return errors + 1;
    errors += preview_expect_failure(small, SIZE_MAX, NULL, "OUTPUT_REFUSED", false);
    errors += rmdir("frame.png") != 0;
    errors += !platform_private_path_absent("frame.png.aprev-stage");
    return errors;
}

static int preview_long_paths(void)
{
    char leaf[APP_PREVIEW_PATH_MAX + 2u];
    char input[sizeof leaf + 64u];
    memset(leaf, 'a', sizeof leaf - 1u);
    leaf[sizeof leaf - 1u] = '\0';
    int n = snprintf(input, sizeof input, "{\"target\":\"demo\",\"out\":\"%s\"}", leaf);
    if (n < 0 || (size_t)n >= sizeof input)
        return 1;
    int errors = preview_expect_failure(input, SIZE_MAX, NULL, "BAD_INPUT", false);

    /* Within input policy, too long for the derived staging leaf. */
    leaf[250] = '\0';
    n = snprintf(input, sizeof input, "{\"target\":\"demo\",\"out\":\"%s\"}", leaf);
    if (n < 0 || (size_t)n >= sizeof input)
        return errors + 1;
    errors += preview_expect_failure(input, SIZE_MAX, NULL, "OUTPUT_REFUSED", false);
    errors += !platform_private_path_absent(leaf);
    return errors;
}

#if !defined(_WIN32)
static int preview_posix_paths(void)
{
    if (!preview_marker("saved"))
        return 1;
    if (symlink("saved", "frame.png") != 0)
        return 1;
    int errors = preview_expect_failure(small, SIZE_MAX, NULL, "OUTPUT_REFUSED", false);
    struct stat st;
    errors += lstat("frame.png", &st) != 0 || !S_ISLNK(st.st_mode);
    errors += !preview_file_equals("saved", "keep", 4);
    errors += unlink("frame.png") != 0;
    errors += remove("saved") != 0;

    if (mkdir("unsafe", 0700) != 0 || chmod("unsafe", 0777) != 0)
        return errors + 1;
    errors += preview_expect_failure(
        "{\"target\":\"demo\",\"out\":\"unsafe/p.png\"}",
        SIZE_MAX, NULL, "OUTPUT_REFUSED", false);
    errors += !platform_private_path_absent("unsafe/p.png");
    errors += !platform_private_path_absent("unsafe/p.png.aprev-stage");
    errors += rmdir("unsafe") != 0;
    return errors;
}

/* Renaming the retained parent cannot redirect publication. Replacing the
 * staging name cannot authorize retirement of the replacement entry. */
static int preview_retained_parent(bool substitute_stage)
{
    static const uint8_t bytes[] = {1, 2, 3};
    const struct app_preview_frame frame = {.png = bytes, .bytes = sizeof bytes};
    struct platform_directory_transaction dir;
    struct platform_directory_child stage;
    platform_directory_transaction_init(&dir);
    platform_directory_child_init(&stage);
    int errors = 1;
    if (!platform_private_directory_create("before") ||
        !platform_directory_transaction_open(&dir, "before") ||
        !platform_directory_child_create(&dir, "image.aprev-stage", &stage))
        goto done;
    if (rename("before", "after") != 0 ||
        !platform_private_directory_create("before"))
        goto done;

    if (substitute_stage) {
        if (rename("after/image.aprev-stage", "after/original") != 0 ||
            !preview_marker("after/image.aprev-stage"))
            goto done;
    }
    enum app_preview_publication result =
        app_preview_finish_stage(&dir, &stage, "image", &frame);
    errors = !platform_private_path_absent("before/image");
    if (substitute_stage) {
        errors += result != APP_PREVIEW_CLEANUP_FAILED;
        errors += !preview_file_equals("after/image.aprev-stage", "keep", 4);
        errors += !platform_private_path_absent("after/image");
    } else {
        errors += result != APP_PREVIEW_SAVED;
        errors += !preview_file_equals("after/image", bytes, sizeof bytes);
    }
done:
    platform_directory_child_close(&stage);
    platform_directory_transaction_close(&dir);
    (void)remove("after/original");
    (void)remove("after/image.aprev-stage");
    (void)remove("after/image");
    (void)remove("before/image.aprev-stage");
    (void)rmdir("before");
    (void)rmdir("after");
    return errors;
}
#endif

static int preview_registry_dimensions(void)
{
    const char *invalid[] = {
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"width\":0}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"height\":0}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"width\":2049}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"height\":2049}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"width\":\"2\"}",
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"height\":\"2\"}"
    };
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "app.run.preview", NULL);
    if (!spec)
        return 1;
    const char *keys[] = {"width", "height"};
    int errors = 0;
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; ++i) {
        struct zcl_command_input_descriptor d = {0};
        errors += !zcl_command_registry_input_descriptor(spec, keys[i], &d);
        errors += d.type != JSON_INT;
        errors += d.minimum != 1;
        errors += d.maximum != APP_PREVIEW_MAX;
        errors += d.allows_string;
    }
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        char input_arg[128];
        int n = snprintf(input_arg, sizeof input_arg, "--input=%s", invalid[i]);
        if (n < 0 || (size_t)n >= sizeof input_arg)
            return errors + 1;
        const char *args[] = {"preview", input_arg};
        errors += zcl_native_command_main(
            "app", args, 2, "", 0, CHAIN_MAIN, false)
            != ZCL_COMMAND_EXIT_INVALID;
        errors += !platform_private_path_absent("frame.png");
        errors += !platform_private_path_absent("frame.png.aprev-stage");
    }
    return errors;
}

static int preview_registry_menus(void)
{
    const struct zcl_command_registry *registry = zcl_command_catalog();
    bool alias = false;
    const struct zcl_command_spec *receive = zcl_command_registry_find(
        registry, "app.receive-copy", &alias);
    int errors = !receive || alias;
    const struct zcl_command_spec *preview = zcl_command_registry_find(
        registry, "app.run.preview", &alias);
    errors += !preview || alias;
    const struct zcl_command_spec *shortcut = zcl_command_registry_find(
        registry, "app.preview", &alias);
    errors += !shortcut || shortcut != preview || !alias;
    char menu[3585];
    const char *branches[] = {"app", "app.run"};
    for (size_t i = 0; i < sizeof branches / sizeof branches[0]; ++i) {
        size_t used = zcl_command_registry_menu_json(
            registry, branches[i], menu, sizeof menu);
        errors += used == 0 || used > 3584;
    }
    char leaf[2817];
    const char *leaves[] = {
        "app.run.preview", "app.preview", "app.receive-copy"
    };
    for (size_t i = 0; i < sizeof leaves / sizeof leaves[0]; ++i) {
        size_t used = zcl_command_registry_describe_json(
            registry, leaves[i], leaf, sizeof leaf);
        errors += used == 0 || used > 2816;
    }
    return errors;
}

static int preview_suite(void)
{
    int errors = preview_registry_menus();
    errors += preview_registry_dimensions();
    errors += preview_cli_pixels();
    errors += preview_success(small, 2, 2, 2);
    errors += preview_success("{\"target\":\"demo\",\"out\":\"frame.png\"}",
                              640, 400, 2);
    errors += preview_success(
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"width\":2048,\"height\":1}",
        2048, 1, 1);
    errors += preview_success(
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"width\":1,\"height\":2048}",
        1, 2048, 2);
    errors += preview_success(
        "{\"target\":\"demo\",\"out\":\"frame.png\",\"width\":2048,\"height\":2048}",
        2048, 2048, 2);
    errors += preview_invalid_inputs();
    errors += preview_allocation_and_budget();
    errors += preview_collisions();
    errors += preview_long_paths();
#if !defined(_WIN32)
    errors += preview_posix_paths();
    errors += preview_retained_parent(false);
    errors += preview_retained_parent(true);
#endif
#ifdef ZCL_TESTING
    platform_directory_child_move_test_fail_durability_once();
    errors += preview_expect_failure(small, SIZE_MAX, NULL, "OUTPUT_UNKNOWN", true);
    errors += platform_private_path_absent("frame.png");
    errors += !platform_private_path_absent("frame.png.aprev-stage");
    errors += remove("frame.png") != 0;
#endif
    return errors;
}

#if !defined(_WIN32)
static int preview_wait_for_fixture(pid_t child)
{
    int status = 0;
    pid_t done;
    do {
        done = waitpid(child, &status, 0);
    } while (done < 0 && errno == EINTR);
    return done != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}
#endif

static int preview_in_directory(const char *path)
{
#if defined(_WIN32)
    char original[PATH_MAX];
    if (!getcwd(original, sizeof original) || chdir(path) != 0)
        return 1;
    int errors = preview_suite();
    errors += chdir(original) != 0;
    return errors;
#else
    pid_t child = fork();
    if (child < 0)
        return 1;
    if (child == 0) {
        if (chdir(path) != 0 || unsetenv("DISPLAY") || unsetenv("WAYLAND_DISPLAY"))
            _exit(1);
        _exit(preview_suite() != 0);
    }
    return preview_wait_for_fixture(child);
#endif
}

int test_app_preview(void)
{
    char root[PATH_MAX], path[PATH_MAX];
    if (!test_mkdtemp(root, sizeof root, "app-preview"))
        return 1;
    int n = snprintf(path, sizeof path, "%s/private", root);
    int errors = 1;
    if (n > 0 && (size_t)n < sizeof path && platform_private_directory_create(path)) {
        errors = preview_in_directory(path);
        errors += rmdir(path) != 0;
    }
    errors += rmdir(root) != 0;
    return errors;
}
