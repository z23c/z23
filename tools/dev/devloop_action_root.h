/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Derive the zcl.action_preimage.v2 identity (vcs/build_action.h) of one
 * real compile: the exact source closure a compiler depfile names, the
 * include lookups that had to MISS for that closure to be chosen, the
 * normalized argv, the allowlisted environment, the toolchain capsule root,
 * the sysroot, the linker, and the ABI generation. The derivation reads
 * files and stats paths; it runs no compiler and never changes what the
 * build does.
 *
 * Negative lookups. For every dependency, in depfile (inclusion) order,
 * each way the compiler could have reached it is one lookup: rel below
 * search dir K probes search dirs 0..K-1 first; the dependency's own dir
 * (a quote include beside its includer) needs no search dir. Every lookup
 * also probes every other directory of a file in the closure (a
 * conservative superset of "the including file's own dir"). Each probed
 * location is asserted absent, or what is there is recorded. A header that
 * later appears earlier in the search order therefore changes the root
 * before anything recompiles.
 *
 * Conditional tests. __has_include, __has_include_next and __has_embed can
 * change what compiles without adding a dependency. Every closure file that
 * spells one is re-read; each literal name it asks about is one conditional
 * lookup probed at every includer and search dir. A test whose argument is
 * not a literal name misses (conditional_lookup_unbound).
 *
 * Climbing names. A lookup name is the depfile path below a dir, so an
 * #include whose name climbs ("../x.h") is only bound when it is a quote
 * name found beside its includer; any other climbing route misses
 * (include_climb_unbound).
 *
 * Argv is an allowlist: every word must be a flag, a valued option whose
 * value names no unbound file, a compile input in the closure or a
 * declared output. Anything else misses (argv_unrecognised). Environment
 * variables that add search dirs (CPATH, LIBRARY_PATH, ...) miss
 * (env_search_unbound) whenever present. The environment is exactly the
 * child's: a name that is neither allowlisted nor passed through misses
 * (env_unbound).
 *
 * Compile window. When the request carries the compile's start (T0), every
 * closure file and every regular file a probe finds must carry a ctime and
 * mtime strictly before it; otherwise the derivation misses
 * (input_changed_during_compile).
 */

#ifndef ZCL_DEVLOOP_ACTION_ROOT_H
#define ZCL_DEVLOOP_ACTION_ROOT_H

#include "vcs/build_action.h"

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define ZCL_ACTION_ROOT_STAGE_HOTSWAP "c23.compile.hotswap-module"
#define ZCL_ACTION_ROOT_STAGE_HOTSWAP_VERSION 1u
#define ZCL_ACTION_ROOT_STAGE_HOTFORK "c23.compile.hotfork-capsule"
#define ZCL_ACTION_ROOT_STAGE_HOTFORK_VERSION 1u
/* Directory under the dev-artifact content store holding preimage objects
 * (<root hex>.preimage) and the last root per unit (last/<unit>.root). */
#define ZCL_ACTION_ROOT_STORE_LANE "action-preimage-v2"
#define ZCL_ACTION_ROOT_MAX_DEPS 4096u

/* The action key of the action that produced one generated input. */
struct zcl_action_root_producer {
    const char *path;       /* canonical token, e.g. "build/gen/x.h" */
    uint8_t action_key[32];
};

/* The link step of the same action, as the compiler driver resolves it. */
struct zcl_action_root_linker {
    bool links;
    const char *ld;          /* absolute, as `cc -print-prog-name=ld` */
    const char *collect2;    /* absolute, or NULL when the driver has none */
    const char *const *argv; /* link argv exactly as executed */
    size_t argc;
};

/* The moment a compile started, on the clock the kernel stamps files with
 * (zcl_action_root_t0_take). A derivation that runs after that compile
 * requires every closure file, and every regular file a probe finds, to
 * carry a ctime and an mtime strictly before it. A stamp at or after it,
 * or in the same whole second when the filesystem records no fraction,
 * means the file changed while the compiler ran: the bytes hashed now may
 * not be the bytes it read, so the derivation misses
 * (input_changed_during_compile) instead of binding them. */
struct zcl_action_root_t0 {
    bool set;
    int64_t sec;
    int64_t nsec;
};

/* Read the file-stamp clock, then wait until it has advanced past that
 * reading (at most one clock tick): a write that finished before this call
 * is stamped before the returned T0, a write after it at or after T0. */
void zcl_action_root_t0_take(struct zcl_action_root_t0 *t0);

/* The environment a keyed compile child runs under, built from the bound
 * set only: every allowlisted name (vcs_action_v2_env_allowlist, bound by
 * value) and the pass-through names PATH, HOME and TMPDIR, copied in parent
 * order, then the fixed compile-cache switches CCACHE_DISABLE=1 and
 * ZCC_DISABLE=1 (a root exists only for an environment that carries both,
 * so no compile cache in the driver command answers a keyed compile).
 * Nothing else in the parent reaches the child. */
#define ZCL_ACTION_ROOT_CHILD_ENV_MAX 32u
#define ZCL_ACTION_ROOT_CHILD_ENV_TEXT 32768u
struct zcl_action_root_child_env {
    const char *v[ZCL_ACTION_ROOT_CHILD_ENV_MAX + 1]; /* NULL-terminated */
    size_t n;
    char text[ZCL_ACTION_ROOT_CHILD_ENV_TEXT];
};

/* PATH, HOME, TMPDIR: they reach the child, but never the root (the
 * programs PATH resolves are bound by their bytes). */
bool zcl_action_root_env_passthrough(const char *entry, size_t name_len);
/* Build the child environment from `parent` (NULL-terminated NAME=value).
 * False (logged) only when the bound set will not fit. */
bool zcl_action_root_child_env(const char *const *parent,
                               struct zcl_action_root_child_env *out);
/* True when `entry` is exactly one of the fixed compile-cache switches
 * every child environment carries (CCACHE_DISABLE=1, ZCC_DISABLE=1). */
bool zcl_action_root_env_cache_off(const char *entry);
/* True when every element of a PATH value is a non-empty absolute dir: an
 * empty or relative element makes execvp search the child's cwd. */
bool zcl_action_root_env_path_absolute(const char *value);
/* The environment this process was started with. */
const char *const *zcl_action_root_parent_env(void);
/* A parent variable that would steer the compile, link or driver if the
 * child saw it: a search variable (env_search_unbound) or a known
 * compiler, linker or loader control (env_influential_unbound), or a PATH
 * with an empty or relative element (env_path_relative). The child
 * never sees it, so a key over the child would silently disagree with what
 * the operator asked for: the key misses by name instead. NULL when the
 * parent names none; `entry_out` receives the first offending entry. */
const char *zcl_action_root_env_refusal(const char *const *parent,
                                        const char **entry_out);

struct zcl_action_root_request {
    /* Canonical absolute checkout root (realpath, no trailing slash). */
    const char *root;
    const char *stage_kind;
    uint32_t stage_version;
    /* argv exactly as executed. Host spellings of `root` become "@root",
     * of system prefixes "@sys"; exact matches of virtual_from[i] become
     * virtual_to[i] (declared outputs such as "@out/object"). */
    const char *const *argv;
    size_t argc;
    const char *const *virtual_from;
    const char *const *virtual_to;
    size_t virtual_count;
    /* Compiler depfile (-MD) naming the dependency closure. */
    const char *depfile;
    /* A generated main input the depfile names only by a temporary
     * spelling (the HOT_FORK unity under build/hotswap-fast/.resident-*):
     * recorded first, under the stable repo-relative `virtual_input_token`
     * (which must lie under build/), hashed from `virtual_input_path`. */
    const char *virtual_input_token;
    const char *virtual_input_path;
    /* The compiler's built-in #include <...> dirs, absolute, in order. */
    const char *const *system_dirs;
    size_t system_dir_count;
    /* Original driver spellings, parallel to system_dirs, when a hook has
     * resolved an admitted toolchain directory. */
    const char *const *system_dirs_raw;
    /* Install prefixes of the driver programs the plan names outside the
     * checkout: canonical absolute paths, each the directory holding a
     * driver program or, when that directory is "bin", its parent. An
     * absolute path under one is bound by its exact spelling as
     * "@sys<abs>", as a system path is. NULL or empty when the plan names
     * none; every other absolute path outside the checkout and the system
     * prefixes is still refused. */
    const char *const *toolchain_roots;
    size_t toolchain_root_count;
    /* `cc -print-sysroot`, absolute; NULL or "" when the driver has none. */
    const char *sysroot;
    uint8_t sysroot_objects_sha3[32];
    struct zcl_action_root_linker linker;
    /* Known producers of generated inputs; any other generated input is
     * recorded with the explicit unknown-producer marker. */
    const struct zcl_action_root_producer *producers;
    size_t producer_count;
    /* When set, a generated input with no known producer is a miss
     * (producer_unknown) instead of carrying the unknown-producer marker. */
    bool require_producers;
    /* NULL-terminated NAME=value list: exactly the child's environment
     * (zcl_action_root_child_env). Allowlisted names are bound by value,
     * PATH/HOME/TMPDIR pass through; any other name misses (env_unbound). */
    const char *const *child_env;
    uint8_t toolchain_root[32];
    uint32_t abi_generation;
    const struct vcs_action_abi_v2 *abi;
    size_t abi_count;
    struct vcs_action_root_ref_v2 harness;
    struct vcs_action_root_ref_v2 fixtures;
    struct vcs_action_root_ref_v2 policy;
    /* When the compile this root describes started; see
     * zcl_action_root_t0. Unset for a derivation before any compile. */
    struct zcl_action_root_t0 compile_t0;
};

/* Miss codes. An incomplete or non-canonical closure yields no root and
 * exactly one of: request_incomplete, depfile_missing, depfile_unreadable,
 * depfile_malformed, closure_empty, closure_too_large,
 * dependency_outside_repo, dependency_missing, dependency_unreadable,
 * dependency_duplicate, producer_unknown, include_dir_outside_repo,
 * search_class_conflict, search_too_large, search_flag_unsupported,
 * includer_unavailable, lookup_unavailable, conditional_lookup_unbound,
 * include_climb_unbound, argv_unrecognised, env_search_unbound,
 * env_unbound, env_path_relative, compile_cache_unbound, probe_unreadable,
 * probe_overflow, argv_noncanonical, env_duplicate, env_noncanonical,
 * builtin_dir_noncanonical, sysroot_noncanonical, linker_unavailable,
 * linker_missing, input_changed_during_compile, encode_refused,
 * out_of_memory. The hooks add
 * closure_unobserved (the build did not complete), toolchain_unavailable,
 * builtin_dir_overflow (the driver's built-in search list will not fit the
 * hook's capacity), driver_facts_unavailable, backend_unresolved (a program
 * the driver runs does not resolve to one file, or its own program prefix
 * holds a same-name program it may take instead), env_influential_unbound,
 * driver_cache_opaque (a word of the driver command is a compile cache or
 * remote compiler no fixed switch turns off), backend_config_unbound (the
 * driver reads a configuration file), argv_unavailable and
 * store_unavailable. */
struct zcl_action_root_result {
    uint8_t root[32];
    char root_hex[65];
    uint8_t *preimage;   /* canonical bytes; zcl_action_root_result_free */
    size_t preimage_len;
    int64_t derive_us;
    uint32_t source_count;
    uint32_t generated_count;
    uint32_t lookups;    /* include lookups recorded */
    uint32_t probes;     /* probed locations actually examined */
    uint32_t present;    /* probed locations that exist */
    uint64_t harness_read_bytes;
    uint32_t harness_hashes;
    uint32_t harness_cache_hits;
    /* When derive returns false: a stable miss code (above) and detail.
     * No root is ever produced for an incomplete closure. */
    char miss[40];
    char why[256];
};

bool zcl_action_root_derive(const struct zcl_action_root_request *req,
                            struct zcl_action_root_result *out);
void zcl_action_root_result_free(struct zcl_action_root_result *out);

/* Trusted-caller compile observation, not execution proof. Begin owns all
 * strings and captures driver facts/environment, then T0. Caller must execute
 * exactly argv/env in cwd. Only -c, -MD, split -o/-MF and the documented
 * bounded compile-flag subset are admitted; no cache or command is executed
 * automatically (bounded compiler fact queries do run). Existing outputs are
 * never removed. Finish is single-use and requires a newly written depfile.
 * Stage c23.compile.observed.v1 binds a fixed compile-only policy and ABI
 * generation 1 with an empty symbol list, not a borrowed hotload ABI.
 * Returned pointers remain borrowed until close. No publication.
 * Begin initializes every supplied output before any failure: *out is NULL
 * and diagnostic is zeroed, then populated with a refusal when available.
 */
struct zcl_compile_observation;
/* As begin, with a separately admitted canonical output directory. Relative
 * argv paths still resolve against source_root (the returned cwd). Only the
 * object and depfile may use output_root; it grants no input authority. */
bool zcl_compile_observation_begin_outputs(
    const char *source_root, const char *output_root,
    const char *const *argv, size_t argc, const char *depfile,
    struct zcl_compile_observation **out,
    struct zcl_action_root_result *diagnostic);
/* Existing action grammar, restricted to valueless/joined semantic compile
 * flags. Does not admit action mode, dependency controls or linker options. */
bool zcl_action_root_semantic_compile_flag(const char *arg);
bool zcl_compile_observation_begin(
    const char *root, const char *const *argv, size_t argc, const char *depfile,
    struct zcl_compile_observation **out,
    struct zcl_action_root_result *diagnostic);
/* Replay facts capture: begin's exact capture (argument grammar, driver
 * facts, child environment, request assembly) with no compile behind it.
 * Neither the object nor the depfile needs to exist yet. The observation is
 * marked replay-only: it names no compile start (compile_t0 stays unset),
 * and zcl_compile_observation_finish refuses it with miss "replay_only",
 * so no warm-store harvest can ever mistake it for a completed compile
 * observation. While replay-only, the populated request is reachable
 * through zcl_compile_observation_request; cwd/argv/env accessors and
 * close work as for begin. */
bool zcl_compile_observation_prepare_replay(
    const char *root, const char *const *argv, size_t argc, const char *depfile,
    struct zcl_compile_observation **out,
    struct zcl_action_root_result *diagnostic);
const char *zcl_compile_observation_cwd(const struct zcl_compile_observation *o);
const char *const *zcl_compile_observation_argv(const struct zcl_compile_observation *o);
const char *const *zcl_compile_observation_env(const struct zcl_compile_observation *o);
bool zcl_compile_observation_finish(struct zcl_compile_observation *o,
    bool compile_succeeded, struct zcl_action_root_result *result);
const struct zcl_action_root_request *zcl_compile_observation_request(
    const struct zcl_compile_observation *o);
size_t zcl_compile_observation_size(void);
void zcl_compile_observation_close(struct zcl_compile_observation *o);
/* SHA3-256 of a regular file's bytes, memoized by its stat identity once
 * settled (the same digest the derivation records). */
bool zcl_action_root_file_sha3(const char *path, uint8_t out[32]);

/* <ZCL_DEV_ARTIFACT_CACHE or ~/.cache/zclassic23/dev-artifacts>/
 * action-preimage-v2, created if absent. */
bool zcl_action_root_store_dir(char *out, size_t cap);
/* Store the preimage as <root hex>.preimage (content-addressed: the name is
 * the root re-derived from the bytes) and record it as the latest root for
 * `unit`. `cause` receives "first", "hit", the first differing field name
 * (vcs_action_field_v2_name), or "previous_unreadable". */
bool zcl_action_root_record(const char *store_dir, const char *unit,
                            const struct zcl_action_root_result *result,
                            char *cause, size_t cause_len,
                            char *why, size_t why_len);
/* Load a stored preimage and prove its name: the bytes must re-derive the
 * requested root. The caller frees *bytes. */
bool zcl_action_root_load(const char *store_dir, const char *root_hex,
                          uint8_t **bytes, size_t *len,
                          char *why, size_t why_len);

/* The hotload compile hook. Fills the action_root* fields of `receipt` for
 * the module compile and link that zcl_devloop_hotswap_build() runs for
 * `owner` (argv rebuilt by the same recipe as its compile and link steps,
 * closure from the published depfile, or NULL when the build did not
 * complete). `t0` is when that compile started (NULL when this derivation
 * follows no compile, e.g. a cache hit). `env` is the very child
 * environment the build spawned that compile and link under (built once per
 * build); NULL builds it from this process's own. Never fails the build: an
 * incomplete closure is recorded as receipt->action_root_miss (a code
 * above) and never as a root. */
struct zcl_devloop_hotswap_build_receipt;
void zcl_devloop_action_root_hotswap(
    const char *root, const char *owner, const char *cc, const char *cflags,
    const char *ldflags, const char *depfile,
    const struct zcl_action_root_t0 *t0,
    const struct zcl_action_root_child_env *env,
    struct zcl_devloop_hotswap_build_receipt *receipt);
/* The same for a HOT_FORK capsule build (hs_hotfork_build): `unity` is the
 * live capsule unity file, recorded under a stable generated token;
 * `depfile` is the published candidate depfile, or NULL on failure. */
void zcl_devloop_action_root_hotfork(
    const char *root, const char *owner, const char *cc, const char *cflags,
    const char *unity, const char *depfile,
    const struct zcl_action_root_t0 *t0,
    const struct zcl_action_root_child_env *env,
    struct zcl_devloop_hotswap_build_receipt *receipt);
/* The root the hot-swap / HOT_FORK artifact cache key binds: the same
 * derivation as the hooks above (`unity` NULL for a hot-swap module, the
 * live capsule unity for HOT_FORK), over the given depfile, never stored.
 * `t0` as for the hooks: set whenever the depfile came from a compile.
 * False with a stable miss code (above) whenever any input cannot be bound
 * completely; the caller then compiles and caches nothing, never keys. */
bool zcl_devloop_action_root_key(
    const char *root, const char *owner, const char *cc, const char *cflags,
    const char *ldflags, const char *unity, const char *depfile,
    const struct zcl_action_root_t0 *t0,
    const struct zcl_action_root_child_env *env, char root_hex[65],
    char miss[40]);
/* Append the action_root* fields to a zcl.hotswap_build_receipt.v1 object. */
struct json_value;
void zcl_devloop_action_root_emit(
    struct json_value *receipt_json,
    const struct zcl_devloop_hotswap_build_receipt *build);

/* True when `dir` may be recorded as a built-in include dir by its exact
 * spelling: absolute, shorter than PATH_MAX, and already lexically normal
 * (no "." or ".." segment, no doubled or trailing slash). */
bool zcl_action_root_builtin_dir_canonical(const char *dir);
bool zcl_action_root_lex_normalize(const char *in, char *out, size_t cap);

/* Parse `cc -xc -E -v /dev/null` output between its two search-list
 * markers into up to `dirs_cap` built-in #include <...> directories.
 * Every entry must satisfy zcl_action_root_builtin_dir_canonical, and the
 * list must fit `dirs_cap` entries of PATH_MAX bytes each. A noncanonical
 * entry sets `miss` to "builtin_dir_noncanonical"; an entry longer than a
 * path buffer or more entries than `dirs_cap` set "builtin_dir_overflow".
 * Either is refused (false, *count_out 0), never truncated or filtered
 * while still returning a usable list. `miss` is a 40-byte buffer (may be
 * NULL). Exposed so a captured driver transcript can be replayed by a test
 * without invoking a compiler. The hook's own capture adds one admission
 * this replay never makes: a dot-dot entry that resolves, on the host, to
 * an existing directory inside the install prefix of the plan's driver
 * (toolchain_roots) is recorded by its resolved name. */
bool zcl_action_root_parse_builtin_dirs(const char *cc_dash_e_v_output,
                                        char dirs[][PATH_MAX],
                                        size_t dirs_cap, size_t *count_out,
                                        char *miss);

/* One word of a `-###` command line, canonical: a driver temporary directly
 * under `tmp`, or under the fallback temp dirs gcc and Clang use when TMPDIR
 * names no directory (gcc's cc + 6 alphanumerics + .ext, or Clang's
 * <stem>-<6+ lowercase hex>.ext) becomes "@tmp" plus its suffix; any other
 * path under `tmp` stays literal; every spelling of `root` becomes "@root".
 * False when `out` is too small. */
bool zcl_action_root_canon_driver_word(const char *word, const char *root,
                                       const char *tmp, char *out,
                                       size_t cap);

/* Parse `cc -### -c ...` output: every program a command line runs (a line
 * that starts with a space; its first word, quotes stripped; the Clang
 * " (in-process)" marker skipped) into `progs`, and the COMPILER_PATH=
 * program-prefix dirs into `prefixes`. Every prefix must be absolute.
 * Refused (false) when nothing runs, a word or list will not fit, or a
 * quote is unterminated; never truncated. */
bool zcl_action_root_parse_driver_programs(const char *cc_dash_hash_output,
                                           char progs[][PATH_MAX],
                                           size_t progs_cap, size_t *progs_n,
                                           char prefixes[][PATH_MAX],
                                           size_t prefixes_cap,
                                           size_t *prefixes_n);

/* One Clang cc1 command in `-###` output must name exactly one absolute
 * -isysroot. A missing, duplicated or malformed spelling is unavailable,
 * never inferred from the host's default SDK. */
bool zcl_action_root_parse_cc1_sysroot(const char *cc_dash_hash_output,
                                      char sysroot[PATH_MAX]);

#endif /* ZCL_DEVLOOP_ACTION_ROOT_H */
