/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: z23-wallet entry point: UTF-8 arguments (GetCommandLineW on
 * Windows), the owner-at-keyboard refusal for agent sessions, and exit
 * codes. 0 ok, 2 bad arguments, 3 window or backend unavailable, 4 shot
 * failed, 5 agent session refused. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zw.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>

/* Every DLL this process loads by name comes from System32: never from the
 * current directory or PATH, where a planted DLL would run inside the wallet.
 * The imports are OS DLLs only, so nothing legitimate is lost. */
static void safe_dll_search(void)
{
    (void)SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
}

/* Explorer launches without HOME. Give the child the same default Z23
 * datadir the wallet discovers under USERPROFILE. */
static void set_node_home(void)
{
    if (GetEnvironmentVariableW(L"HOME", NULL, 0)) return;
    wchar_t home[ZW_PATH];
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", home, ZW_PATH);
    if (n && n < ZW_PATH) (void)SetEnvironmentVariableW(L"HOME", home);
}

/* Output of --help/--version goes to the parent console when there is one,
 * without clobbering stdout/stderr that a caller already redirected to a pipe
 * or file. The program itself has no console window. */
static void attach_console(void)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    int need_out = (!out || out == INVALID_HANDLE_VALUE ||
                    GetFileType(out) == FILE_TYPE_UNKNOWN);
    int need_err = (!err || err == INVALID_HANDLE_VALUE ||
                    GetFileType(err) == FILE_TYPE_UNKNOWN);
    if ((need_out || need_err) && AttachConsole(ATTACH_PARENT_PROCESS)) {
        FILE *f = NULL;
        if (need_out) f = freopen("CONOUT$", "w", stdout);
        if (need_err) f = freopen("CONOUT$", "w", stderr);
        (void)f;
    }
}

static char **utf8_argv(int *argc)
{
    int n = 0;
    wchar_t **w = CommandLineToArgvW(GetCommandLineW(), &n);
    if (!w) return NULL;
    char **v = calloc((size_t)n + 1, sizeof(*v));
    for (int i = 0; v && i < n; i++) {
        int len = WideCharToMultiByte(CP_UTF8, 0, w[i], -1, NULL, 0, NULL, NULL);
        v[i] = len > 0 ? malloc((size_t)len) : NULL;
        if (!v[i] || WideCharToMultiByte(CP_UTF8, 0, w[i], -1, v[i], len, NULL, NULL) <= 0) {
            v = NULL;
            break;
        }
    }
    LocalFree(w);
    *argc = n;
    return v;
}
#endif

int main(int argc, char **argv)
{
#if defined(_WIN32)
    safe_dll_search();
    attach_console();
    int wargc = 0;
    char **uv = utf8_argv(&wargc);
    if (uv) { argc = wargc; argv = uv; }
#endif
    if (getenv("ZCL_AGENT_SESSION")) {
        fprintf(stderr, "z23-wallet is for the owner at the keyboard; agent sessions use z23 core commands\n");
        return 5;
    }
    struct zw_options o;
    char err[160];
    if (!zw_args_parse(argc, argv, &o, err, sizeof(err))) {
        fprintf(stderr, "z23-wallet: %s\n", err);
        return 2;
    }
    if (o.help) { fputs(zw_args_help(), stdout); return 0; }
    if (o.version) { puts("z23-wallet " ZW_VERSION " (" ZW_RELEASE_DATE ")"); return 0; }
#if defined(_WIN32)
    if (o.backend != GUI_BACKEND_HEADLESS) set_node_home();
#endif
    zw_log_open(o.log);
    int rc = zw_app_run(&o);
    zw_log_close();
    return rc;
}
