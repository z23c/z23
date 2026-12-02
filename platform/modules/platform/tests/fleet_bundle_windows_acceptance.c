/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0.
 * Exercise the production bundle file boundary without a node or swarm.
 * LTO discards unused swarm entry points at the standalone fixture link;
 * the exercised file functions and platform implementations are unmodified. */
#include "../../../../tools/command/native_fleet_bundle.c"
#include "platform/windows_path.h"
#include <windows.h>
#include <winioctl.h>

#define REQUIRE(expr) do { if (!(expr)) { \
    fprintf(stderr, "fleet_bundle: line %d: %s (win32=%lu)\n", \
            __LINE__, #expr, (unsigned long)GetLastError()); return 1; \
} } while (0)

/* Same privilege-free junction fixture used by plugin storage acceptance. */
static bool fixture_junction(const char *path, const char *target)
{
    wchar_t link[32768], plain[32768], absolute[32768];
    if (!platform_windows_wide_path(path, link) ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, target, -1, plain, 32768) ||
        !GetFullPathNameW(plain, 32768, absolute, NULL) ||
        !CreateDirectoryW(link, NULL)) return false;
    HANDLE h = CreateFileW(link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    struct {
        DWORD tag;
        USHORT length, reserved;
        USHORT substitute_offset, substitute_length, print_offset, print_length;
        WCHAR path[2048];
    } data = {.tag = IO_REPARSE_TAG_MOUNT_POINT};
    size_t count = wcslen(absolute);
    bool ok = count < 900u;
    if (ok) {
        memcpy(data.path, L"\\??\\", 4 * sizeof(WCHAR));
        memcpy(data.path + 4, absolute, (count + 1u) * sizeof(WCHAR));
        data.substitute_length = (USHORT)((count + 4u) * sizeof(WCHAR));
        data.print_offset = (USHORT)(data.substitute_length + sizeof(WCHAR));
        data.print_length = (USHORT)(count * sizeof(WCHAR));
        memcpy((BYTE *)data.path + data.print_offset, absolute,
               (count + 1u) * sizeof(WCHAR));
        data.length = (USHORT)(8u + data.print_offset + data.print_length + sizeof(WCHAR));
        DWORD transferred = 0;
        ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, &data,
            (DWORD)data.length + 8u, NULL, 0, &transferred, NULL) != 0;
    }
    CloseHandle(h);
    return ok;
}

int main(void)
{
    char temp[MAX_PATH], root[MAX_PATH], source[1024], output[1024], link[1024];
    REQUIRE(GetTempPathA(sizeof temp, temp));
    REQUIRE(GetTempFileNameA(temp, "zfb", 0, root));
    REQUIRE(DeleteFileA(root) && CreateDirectoryA(root, NULL));
    REQUIRE(snprintf(source, sizeof source, "%s/source.bin", root) > 0);
    REQUIRE(snprintf(output, sizeof output, "%s/output.bin", root) > 0);
    REQUIRE(snprintf(link, sizeof link, "%s/junction", root) > 0);
    REQUIRE(platform_path_is_absolute(source));
    REQUIRE(!platform_path_is_absolute("C:relative.bundle"));
    REQUIRE(!platform_path_is_absolute("/drive-relative.bundle"));
    uint8_t original[256], actual[257];
    for (size_t i = 0; i < sizeof original; ++i) original[i] = (uint8_t)i;
    FILE *f = fopen(source, "wb");
    REQUIRE(f);
    REQUIRE(fwrite(original, 1, sizeof original, f) == sizeof original);
    REQUIRE(fclose(f) == 0);
    struct zcl_fleet_bundle_outcome out = {0};
    uint8_t *bytes = NULL;
    size_t len = 0;
    REQUIRE(zfb_read_file(source, &bytes, &len, &out) == ZCL_FLEET_BUNDLE_DONE);
    REQUIRE(len == sizeof original && !memcmp(bytes, original, len));
    free(bytes);
    REQUIRE(zfb_write_out(output, original, sizeof original, &out) == ZCL_FLEET_BUNDLE_DONE);
    REQUIRE(zfb_write_out(output, (const uint8_t *)"bad", 3, &out) == ZCL_FLEET_BUNDLE_REFUSED);
    REQUIRE(!strcmp(out.code, "OUT_EXISTS"));
    f = fopen(output, "rb");
    REQUIRE(f);
    REQUIRE(fread(actual, 1, sizeof actual, f) == sizeof original);
    REQUIRE(fclose(f) == 0 && !memcmp(actual, original, sizeof original));
    REQUIRE(zfb_read_file(root, &bytes, &len, &out) == ZCL_FLEET_BUNDLE_REFUSED);
    REQUIRE(!strcmp(out.code, "FILE_NOT_REGULAR"));
    REQUIRE(fixture_junction(link, root));
    REQUIRE(platform_file_shape_read(link) == PLATFORM_FILE_SHAPE_SYMLINK);
    REQUIRE(zfb_read_file(link, &bytes, &len, &out) == ZCL_FLEET_BUNDLE_REFUSED);
    REQUIRE(zfb_write_out(link, original, sizeof original, &out) == ZCL_FLEET_BUNDLE_REFUSED);
    REQUIRE(RemoveDirectoryA(link));
    f = fopen(source, "wb");
    REQUIRE(f && fclose(f) == 0);
    REQUIRE(zfb_read_file(source, &bytes, &len, &out) == ZCL_FLEET_BUNDLE_REFUSED);
    REQUIRE(!strcmp(out.code, "FILE_EMPTY"));
    f = fopen(source, "wb");
    REQUIRE(f);
    REQUIRE(fseek(f, VCS_BUNDLE_MAX_BYTES, SEEK_SET) == 0 && fputc(0, f) == 0);
    REQUIRE(fclose(f) == 0);
    REQUIRE(zfb_read_file(source, &bytes, &len, &out) == ZCL_FLEET_BUNDLE_REFUSED);
    REQUIRE(!strcmp(out.code, "FILE_TOO_LARGE"));
    REQUIRE(DeleteFileA(source) && DeleteFileA(output) && RemoveDirectoryA(root));
    puts("fleet_bundle_windows_acceptance: PASS");
    return 0;
}
