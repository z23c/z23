/* Copyright (c) 2009-2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#include "util/util.h"
#include "util/parse_num.h"
#include "chain/chainparamsbase.h"
#include "chain/chainparams.h"
#include "platform/file_stream.h"
#include "platform/private_directory.h"
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <shlobj.h>
#include <io.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

#ifdef __linux__
#include <sched.h>
#endif

struct arg_entry g_args[MAX_ARGS];
int g_nargs = 0;

static char cachedDataDir[4096] = "";
static char cachedDataDirNet[4096] = "";
/* A rejected option must never redirect startup into the default datadir. */
static bool args_overflow;

void ClearDataDirCache(void)
{
    cachedDataDir[0] = '\0';
    cachedDataDirNet[0] = '\0';
}

static int find_arg(const char *key)
{
    if (!key) return -1;
    for (int i = 0; i < g_nargs; i++) {
        if (strcmp(g_args[i].key, key) == 0)
            return i;
    }
    return -1;
}

static bool parse_arg(const char *arg, char key[MAX_ARG_LEN],
                      char value[MAX_ARG_LEN])
{
    const char *eq = strchr(arg, '=');
    if (eq) {
        size_t klen = (size_t)(eq - arg);
        if (klen >= MAX_ARG_LEN || strlen(eq + 1) >= MAX_ARG_LEN) return false;
        memcpy(key, arg, klen);
        key[klen] = '\0';
        memcpy(value, eq + 1, strlen(eq + 1) + 1);
    } else {
        if (strlen(arg) >= MAX_ARG_LEN) return false;
        memcpy(key, arg, strlen(arg) + 1);
        value[0] = '\0';
    }
    return true;
}

static void interpret_negative_args(void)
{
    for (int i = 0; i < g_nargs; i++) {
        if (strncmp(g_args[i].key, "-no", 3) == 0) {
            char positive[MAX_ARG_LEN];
            positive[0] = '-';
            memcpy(positive + 1, g_args[i].key + 3, strlen(g_args[i].key + 3) + 1);
            if (find_arg(positive) < 0 && g_nargs < MAX_ARGS) {
                bool val = !GetBoolArg(g_args[i].key, false);
                memcpy(g_args[g_nargs].key, positive, strlen(positive) + 1);
                memcpy(g_args[g_nargs].value, val ? "1" : "0", 2);
                g_nargs++;
            }
        }
    }
}

void ParseParameters(int argc, const char *const argv[])
{
    ClearDataDirCache();
    g_nargs = 0;
    args_overflow = false;
    if (!argv) return;
    for (int i = 1; i < argc && g_nargs < MAX_ARGS; i++) {
        const char *arg = argv[i];
        if (!arg || arg[0] != '-') break;
        char key[MAX_ARG_LEN], value[MAX_ARG_LEN];
        if (!parse_arg(arg, key, value)) {
            args_overflow = true;
            continue;
        }
        const char *k = key[1] == '-' ? key + 1 : key;
        int idx = find_arg(k);
        if (idx < 0) {
            idx = g_nargs++;
            memcpy(g_args[idx].key, k, strlen(k) + 1);
        }
        memcpy(g_args[idx].value, value, strlen(value) + 1);
    }
    interpret_negative_args();
}


/* ── the node's own config file ────────────────────────────────────────────
 *
 * ParseParameters() reads argv and nothing else, so before this existed a
 * setting could only be delivered by editing the service unit's ExecStart.
 * `z23 join` has to be able to persist -packagehost/-buildworker for the NEXT
 * boot without touching systemd and without ever restarting the node itself,
 * which is what this reader is for.
 *
 * PRECEDENCE: the command line ALWAYS wins. A key already present in g_args
 * (i.e. supplied on argv) is left exactly as parsed; the file only fills keys
 * argv did not mention. That ordering is what keeps a unit's ExecStart the
 * final authority on a running fleet node.
 *
 * `-datadir` and `-conf` are deliberately IGNORED from inside the file: the
 * file's own path is derived from the datadir, so honouring a datadir there
 * would mean the file could relocate the directory it was just read out of.
 */
/* Strips the comment and surrounding blanks; returns the trimmed text, or
 * NULL for a blank line. */
static char *config_line_text(char *line)
{
    char *s = line;
    char *hash = strchr(s, '#');
    if (hash)
        *hash = '\0';
    while (*s == ' ' || *s == '\t')
        s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' ||
                     s[n - 1] == ' ' || s[n - 1] == '\t'))
        s[--n] = '\0';
    return n == 0 ? NULL : s;
}

/* Splits "flag=value" into a dash-prefixed key and value; false when the
 * line names no usable flag. */
static bool config_bare(const char *s, char key[MAX_ARG_LEN],
                        char value[MAX_ARG_LEN])
{
    if (strlen(s) >= MAX_ARG_LEN - 1) return false;
    key[0] = '-';
    memcpy(key + 1, s, strlen(s) + 1);
    value[0] = '\0';
    return true;
}

static bool config_split(char *s, char key[MAX_ARG_LEN],
                         char value[MAX_ARG_LEN])
{
    /* A leading dash is optional: both `packagehost=1` and
     * `-packagehost=1` name the same flag, so a line copy-pasted out of
     * an ExecStart works unchanged. */
    if (*s == '-')
        s++;
    if (!*s)
        return false;
    char *eq = strchr(s, '=');
    if (!eq) return config_bare(s, key, value);
    size_t klen = (size_t)(eq - s);
    /* Trim space between the key and the '=' so `packagehost = 1`
     * is not read as a flag literally named "packagehost ". */
    while (klen > 0 && (s[klen - 1] == ' ' || s[klen - 1] == '\t'))
        klen--;
    if (klen == 0 || klen >= MAX_ARG_LEN - 1)
        return false;
    memcpy(key + 1, s, klen);
    key[0] = '-';
    key[klen + 1] = '\0';
    const char *v = eq + 1;
    while (*v == ' ' || *v == '\t')
        v++;
    if (strlen(v) >= MAX_ARG_LEN)
        return false;
    memcpy(value, v, strlen(v) + 1);
    return true;
}

/* Discard an overlong physical record, including its continuation. Short
 * final records need no newline, matching ordinary text configuration. */
static bool config_read_line(FILE *f, char line[MAX_ARG_LEN * 2])
{
    size_t n = 0;
    bool seen = false, invalid = false;
    int c;
    while ((c = fgetc(f)) != EOF) {
        seen = true;
        if (c == '\n')
            break;
        if (c == '\0')
            invalid = true;
        if (n < MAX_ARG_LEN * 2 - 1)
            line[n++] = (char)c;
        else
            invalid = true;
    }
    if (ferror(f) || !seen) {
        line[0] = '\0';
        return false;
    }
    line[invalid ? 0 : n] = '\0';
    return true;
}

static bool config_line_has_key(char *line, const char *wanted)
{
    char key[MAX_ARG_LEN], value[MAX_ARG_LEN];
    char *s = config_line_text(line);
    if (!s || !config_split(s, key, value)) return false;
    const char *normalized = key[0] == '-' && key[1] == '-' ? key + 1 : key;
    return strcmp(normalized, wanted) == 0;
}

int ConfigFileHasKey(const char *path, const char *wanted)
{
    if (!path || !wanted) return -1;
    if (!*path) return 0;
    FILE *f = platform_file_stream_open_read(path);
    if (!f) return errno == ENOENT ? 0 : -1;
    int found = 0;
    char line[MAX_ARG_LEN * 2];
    while (config_read_line(f, line)) {
        if (config_line_has_key(line, wanted)) {
            found = 1;
            break;
        }
    }
    bool ok = !ferror(f);
    if (fclose(f) != 0) ok = false;
    return ok ? found : -1;
}

int ReadConfigFile(const char *path)
{
    if (!path || !path[0])
        return -1;
    FILE *f = platform_file_stream_open_read(path);
    if (!f)
        return -1;

    int applied = 0;
    char line[MAX_ARG_LEN * 2];
    while (config_read_line(f, line)) {
        char key[MAX_ARG_LEN];
        char value[MAX_ARG_LEN];
        char *s = config_line_text(line);
        if (!s || !config_split(s, key, value))
            continue;
        if (strcmp(key, "-datadir") == 0 || strcmp(key, "-conf") == 0)
            continue;
        if (find_arg(key) >= 0)   /* argv already decided this one */
            continue;
        if (g_nargs >= MAX_ARGS)
            break;
        memcpy(g_args[g_nargs].key, key, strlen(key) + 1);
        memcpy(g_args[g_nargs].value, value, strlen(value) + 1);
        g_nargs++;
        applied++;
    }
    fclose(f);
    return applied;
}

/* <datadir>/z23.conf for the CURRENT argv, without creating anything. The
 * deliberate difference from GetDataDir() is that this never mkdir()s and
 * never populates the datadir cache: resolving a config-file path must not
 * be the thing that mints an operator's data directory (`z23 help` on a
 * fresh box would otherwise leave one behind). */
void GetConfigFilePath(const char *datadir, char *out, size_t out_size)
{
    if (!out || out_size == 0)
        return;
    char dir[4096];
    out[0] = '\0';
    if (args_overflow) return;
    if (datadir && datadir[0]) {
        if (strlen(datadir) >= sizeof(dir)) return;
        memcpy(dir, datadir, strlen(datadir) + 1);
    } else {
        int idx = find_arg("-datadir");
        if (idx >= 0 && g_args[idx].value[0])
            memcpy(dir, g_args[idx].value, strlen(g_args[idx].value) + 1);
        else
            GetDefaultDataDir(dir, sizeof(dir));
    }
    if (!dir[0]) return;
    int n = snprintf(out, out_size, "%s/%s", dir, ZCL_NODE_CONFIG_FILENAME);
    if (n < 0 || (size_t)n >= out_size) out[0] = '\0';
}

/* Last nonempty -datadir= / --datadir= from ANYWHERE in argv.
 *
 * The argument TABLE cannot answer this on its own: ParseParameters stops at
 * the first token that does not begin with '-', so for a CLI invocation like
 * `z23 zcode work toolchain -datadir=/tmp/x` it parses nothing at all and
 * find_arg("-datadir") returns the default. Resolving the config file from
 * that table would silently read the WRONG datadir's config — the operator's
 * live node instead of the instance they named. Scanning argv directly is the
 * same "scanned anywhere in argv" rule engine/entry/main.c already applies to its other
 * mode selectors. Returns false when no -datadir was given. */
bool ArgvDataDir(int argc, const char *const argv[], char *out, size_t out_size)
{
    if (!out || out_size == 0)
        return false;
    out[0] = '\0';
    if (!argv)
        return false;
    bool found = false;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!a)
            continue;
        if (a[0] == '-' && a[1] == '-')
            a++;
        if (strncmp(a, "-datadir=", 9) != 0)
            continue;
        if (!a[9])
            continue;
        size_t len = strlen(a + 9);
        found = len < out_size;
        if (found) memcpy(out, a + 9, len + 1);
        else out[0] = '\0';
    }
    return found;
}
const char *GetArg(const char *arg, const char *default_val)
{
    int idx = find_arg(arg);
    if (idx >= 0)
        return g_args[idx].value;
    return default_val;
}

int64_t GetArgInt(const char *arg, int64_t default_val)
{
    int idx = find_arg(arg);
    if (idx >= 0)
        return strtoll(g_args[idx].value, NULL, 10);
    return default_val;
}

bool GetBoolArg(const char *arg, bool default_val)
{
    int idx = find_arg(arg);
    if (idx >= 0) {
        if (g_args[idx].value[0] == '\0')
            return true;
        int64_t value;
        if (!zcl_parse_i64(g_args[idx].value, &value))
            return default_val;
        return value != 0;
    }
    return default_val;
}

bool SetArgDefault(const char *arg, const char *value)
{
    if (!arg || !arg[0] || !value)
        return false;
    if (find_arg(arg) >= 0)
        return false;
    if (strlen(arg) >= MAX_ARG_LEN || strlen(value) >= MAX_ARG_LEN)
        return false;
    if (g_nargs >= MAX_ARGS)
        return false;
    memcpy(g_args[g_nargs].key, arg, strlen(arg) + 1);
    memcpy(g_args[g_nargs].value, value, strlen(value) + 1);
    g_nargs++;
    return true;
}



bool LogAcceptCategory(const char *category)
{
    if (category != NULL) {
        /* Category logging emits only when -debug (optionally
         * -debug=<category>) was passed on the command line. */
        for (int i = 0; i < g_nargs; i++) {
            if (strcmp(g_args[i].key, "-debug") == 0) {
                if (g_args[i].value[0] == '\0' ||
                    strcmp(g_args[i].value, "1") == 0 ||
                    strcmp(g_args[i].value, category) == 0)
                    return true;
            }
        }
        return false;
    }
    return true;
}

int LogPrintStr(const char *str)
{
    if (!str) return 0;
    size_t len = strlen(str);
    if (len > INT_MAX || fputs(str, stderr) == EOF) return -1;
    return (int)len;
}

void GetDefaultDataDir(char *out, size_t out_size)
{
    GetDefaultDataDirUnder(getenv("HOME"), out, out_size);
}

static int format_default_data_dir(const char *home, char *out, size_t out_size)
{
    int n;
#ifdef _WIN32
    (void)home;
    char path[MAX_PATH];
    typedef HRESULT (WINAPI *folder_fn)(HWND, int, HANDLE, DWORD, LPSTR);
    /* Avoid eager Shell32 loading before a confined selfexec reaches main. */
    HMODULE shell = LoadLibraryExW(L"shell32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    folder_fn folder = NULL;
    FARPROC symbol = shell ? GetProcAddress(shell, "SHGetFolderPathA") : NULL;
    static_assert(sizeof(folder) == sizeof(symbol), "Windows folder symbol width");
    memcpy(&folder, &symbol, sizeof(folder));
    if (!folder)
        fprintf(stderr, "util: Cannot find the Windows app data folder; using the ZClassic folder in the current directory. Use -datadir to choose a data folder.\n");
    HRESULT status = folder ? folder(NULL, CSIDL_APPDATA, NULL, 0, path) : E_FAIL;
    if (shell) FreeLibrary(shell);
    if (status == S_OK)
        n = snprintf(out, out_size, "%s\\ZClassic", path);
    else
        n = snprintf(out, out_size, "ZClassic");
#elif defined(__APPLE__)
    if (home && home[0])
        n = snprintf(out, out_size, "%s/Library/Application Support/ZClassic", home);
    else
        n = snprintf(out, out_size, "/ZClassic");
#else
    if (home && home[0])
        n = snprintf(out, out_size, "%s/.zclassic-c23", home);
    else
        n = snprintf(out, out_size, "/.zclassic-c23");
#endif
    return n;
}

void GetDefaultDataDirUnder(const char *home, char *out, size_t out_size)
{
    if (!out || !out_size) return;
    int n = format_default_data_dir(home, out, out_size);
    if (n < 0 || (size_t)n >= out_size) out[0] = '\0';
}

static bool AppendNetworkDataDir(char *path, size_t path_size)
{
    const struct base_chain_params *bp = BaseParams();
    /* Research startup supplies the final profile directory. */
    if (chain_research_profile_current() || !bp || !bp->strDataDir[0])
        return true;

    size_t len = strlen(path);
    if (len + 1 >= path_size)
        return false;
#ifdef _WIN32
    int n = snprintf(path + len, path_size - len, "\\%s", bp->strDataDir);
#else
    int n = snprintf(path + len, path_size - len, "/%s", bp->strDataDir);
#endif
    return n >= 0 && (size_t)n < path_size - len;
}

/* Create the data directory so that only the user running the node can read
 * it. The datadir holds the wallet and the RPC cookie, so a wider ACL hands
 * out spending authority.
 *
 * CreateDirectoryA(path, NULL) did not do this: a NULL security descriptor
 * means the new directory INHERITS the parent's ACL, so
 * `zclassic -datadir=D:\node` gave every principal in D:\'s default
 * `Users: Modify` entry read access to the wallet. The POSIX arm was already
 * mkdir(path, 0700). platform_private_directory_ensure() is the portable
 * primitive that means the same thing on both: POSIX mkdir(path, 0700) then
 * an owner/exact-0700-mode/no-symlink re-check of the result; Windows
 * CreateDirectoryW with an explicit owner+SYSTEM-only descriptor then a
 * re-check of the live handle's actual ACL, owner and reparse state.
 *
 * Existing paths are accepted only when that same private-directory contract
 * holds. Callers receive failure before the path is cached or used. */
static bool EnsurePrivateDataDir(const char *path)
{
    return platform_private_directory_ensure(path);
}

bool SetDataDir(const char *datadir)
{
    ClearDataDirCache();
    if (!datadir || !datadir[0])
        return true;

    char base[sizeof(cachedDataDir)];
    char network[sizeof(cachedDataDirNet)];
    size_t len = strlen(datadir);
    if (len >= sizeof(base)) return false;
    memcpy(base, datadir, len + 1);
    memcpy(network, datadir, len + 1);
    if (!AppendNetworkDataDir(network, sizeof(network))) return false;

    if (!EnsurePrivateDataDir(base) || !EnsurePrivateDataDir(network))
        return false;
    memcpy(cachedDataDir, base, strlen(base) + 1);
    memcpy(cachedDataDirNet, network, strlen(network) + 1);
    return true;
}

static void resolve_data_dir(char *out, size_t out_size)
{
    int idx = find_arg("-datadir");
    if (idx >= 0 && g_args[idx].value[0]) {
        if (strlen(g_args[idx].value) >= out_size) return;
        memcpy(out, g_args[idx].value, strlen(g_args[idx].value) + 1);
    } else {
        GetDefaultDataDir(out, out_size);
    }
}

void GetDataDir(bool fNetSpecific, char *out, size_t out_size)
{
    if (!out || !out_size) return;
    out[0] = '\0';
    if (args_overflow) return;
    char *cached = fNetSpecific ? cachedDataDirNet : cachedDataDir;
    if (cached[0]) {
        if (strlen(cached) < out_size) memcpy(out, cached, strlen(cached) + 1);
        return;
    }

    resolve_data_dir(out, out_size);

    if (!out[0] || (fNetSpecific && !AppendNetworkDataDir(out, out_size))) {
        out[0] = '\0';
        return;
    }

    if (strlen(out) >= 4096 || !EnsurePrivateDataDir(out)) {
        out[0] = '\0';
        return;
    }

    memcpy(cached, out, strlen(out) + 1);
}






int GetNumCores(void)
{
#ifdef _WIN32
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return (int)si.dwNumberOfProcessors;
#elif defined(_SC_NPROCESSORS_ONLN)
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int)n : 1;
#else
    return 1;
#endif
}
