# The one-file lab

Build, test and run one C23 file locally with `z23 lab`, part of Z23's
pre-v1 Personal Compute Network. You or your AI assistant can try a small
change on the Linux host running the lab, without a repository or build tree.
The lab runs the program under confinement and returns one JSON receipt with
compiler diagnostics by line and column, exit code or signal, stdout, stderr,
sanitizer findings, and the confinement applied.
<!-- claim: symbol-present lab.run engine/composition/commands/lab.def # confined one-file build and run with a receipt -->

Why: [the historical flash unit record](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/agent/FLASH_UNIT.md) records agents finishing 0 of
10 multi-file tasks and 2 of 2 single-file tasks with a pinned test. The lab
makes the second shape available without a pinned test: the program is its own
test, and `lab test` adds expected output.

Linux only. Where Landlock or seccomp cannot be applied, `lab run` and
`lab test` refuse with `LAB_UNCONFINED` and never run the program; a
`--compile_only=true` request refuses the same way, because an unconfined
compiler can read any reachable file and leak it through diagnostics
(`#include`, `#embed`). Other platforms refuse with `LAB_UNSUPPORTED`.

## Commands

| Command | Purpose |
|---|---|
| `z23 lab run <file.c>` | compile and run once; receipt `zcl.lab_run.v1` |
| `z23 lab test <file.c> --cases=<json>` | compile once, run each case; receipt `zcl.lab_test.v1` |
| `z23 lab check <file.c> [--cases=<json>]` | one call: `lab test` (or `lab run` without `cases`) plus a typed verdict and the first fix; reply `zcl.lab_check.v1` |
| `z23 lab show <root>` | print the stored receipt for a root |
| `z23 lab promote <file.c> --cases=<json> --name=<n> --version=<v> --key=<file>` | sign a file that passes its cases as a one-shot plugin; receipt `zcl.lab_promote.v1` |
| `z23 lab live <file.c> --cases=<json> --name=<n> --version=<v> --key=<file> [--stdin=<s>]` | promote, install, switch and (with `stdin` or `args`) call, in one call; receipt `zcl.lab_live.v1` |

The program reaches the lab one of two ways: `file` (a `.c` path) or
`source` (the same text inline in the `--input` document, at most 256 KiB).
Exactly one of them is required; both or neither is `LAB_BAD_INPUT`. An
empty value is `INVALID_INPUT` at the registry, before the handler runs;
`source` over 256 KiB is `LAB_TOO_LARGE`. Linux caps one argv string at
128 KiB (`MAX_ARG_STRLEN`), so from a shell a document over about 128 KiB
must arrive on `--input=-` (stdin) or `--input-file=<absolute path>`; MCP
takes it inline in its 1 MiB frame. An inline
program is compiled as `inline.c` and its receipt says `"file":"<inline>"`;
the root is the SHA3-512 of the bytes either way, so an inline program and a
file holding the same bytes under a different name are two programs.
`lab promote` still takes `file` only: it signs and exports what it loads.
`lab live` takes either, so an inline program can go the whole way to a
current plugin.
`lab run` inputs: `stdin` (string, at most 64 KiB), `args` (at most 32
strings), `deps` (see [Installed packages as
dependencies](#installed-packages-as-dependencies)), `sanitize` (default
true), `timeout_ms` (default 5000, at most 60000), `mem_mb` (default 256, at
most 2048), `fresh`, `compile_only`.
`lab test` takes `cases` (a JSON file path or an inline array of at most 256
objects with `name` and optional `stdin`, `args`, `expect_stdout`,
`expect_exit`), the same `deps`, and the same `sanitize`, `timeout_ms`,
`mem_mb`, `fresh`. `lab check` takes the same inputs, `deps` included, plus
`stdin` and `args` for a request without `cases`, which runs once as `lab run`
does; any other unknown key is refused as undeclared.
Each case member must occur once, after JSON escape decoding. Literal or
escaped duplicates refuse with `LAB_BAD_CASES` before hashing, cache lookup,
or compilation. `lab promote` shares this validation before any build or
publication work; valid case roots and ordinary cache reuse are unchanged.
<!-- claim: symbol-present lab_case_known_keys tools/command/native_lab_test_command.c -->

Unambiguous short printable ASCII differences keep their existing line text. Long or
unsafe lines identify the first differing byte column (one-based), expected
and actual two-digit `\xHH` bytes or `EOF`/`LF`, and a bounded escaped window
around that position. Raw invalid UTF-8 bytes remain distinct from the valid
UTF-8 encoding of U+FFFD; receipt serialization does not erase that distinction.
These diagnostics share the existing escaped per-case and total budgets.
<!-- claim: symbol-present lab_diff_bytes tools/command/native_lab_test_command.c -->

```
$ z23 lab run tests/fixtures/lab/hello.c        # data member, trimmed of compiler_id
{"root":"59a65c99...eb7f185e","kind":"run","file":"tests/fixtures/lab/hello.c",
 "compile":{"ok":true,"wall_us":349160,"diagnostics":[],"raw_tail":"","detail":""},
 "run":{"ran":true,"exit_code":0,"signal":0,"signal_name":"","timed_out":false,
        "wall_us":3899,"max_rss_kb":6400,"stdout":"hello, lab\n",
        "stdout_truncated":false,"stderr":"","stderr_truncated":false},
 "sanitizer":{"enabled":true,"status":"enabled","findings":0,"first":""},
 "confinement":{"landlock":true,"pidns":true,"landlock_abi":4,"seccomp":true,"no_new_privs":true,
                "network":"denied","filesystem":"private workdir",
                "processes":"no fork; threads only","signals":"own PID namespace"},
 "cache":{"hit":false}}
```

A compile error (`tests/fixtures/lab/compile_error.c`) returns
`compile.ok:false` and one row per diagnostic, and `run.ran:false`:

```
"diagnostics":[{"line":4,"col":12,"severity":"error",
  "message":"'undefined_symbol' undeclared (first use in this function)"},
 {"line":4,"col":12,"severity":"note","message":"each undeclared identifier is
  reported only once for each function it appears in"}]
```

`dev.hotswap.probe`'s build refusal carries the same rows with a `file`
beside them (`docs/dev/HOTSWAP.md`).

The outer `ok` describes receipt production, not whether your program compiled
or passed. After a compile failure, `data.next_action` tells you to fix the
reported diagnostics, then repeat your command. This also applies to a cached
failure. It is guidance for an edit, not an automatic retry command. The guidance
is added to the reply after receipt retrieval; it does not change the stored receipt.

<!-- claim: symbol-present next_action tools/command/native_lab_command.c # compile-failure edit guidance -->

An undefined-behavior finding (`ub.c`) is counted and quoted:

```
"sanitizer":{"enabled":true,"status":"enabled","findings":1,
 "first":"ub.c:9:7: runtime error: signed integer overflow: 1 + 2147483647 cannot be represented in type 'int'\n"}
```

`lab test` on `adder.c` with `adder_cases.json` (three pass, one expectation is
wrong):

```
"passed":3,"failed":1,"cases":[
 {"name":"adds","pass":true,"exit_code":0,"signal":0,"wall_us":4014,"diff":""},
 {"name":"adds negative","pass":true,...},
 {"name":"wrong expectation","pass":false,"exit_code":0,"signal":0,"wall_us":3165,
  "diff":"line 1: expected \"6\\n\" got \"5\\n\""},
 {"name":"no input fails","pass":true,"exit_code":1,...}]
```

A case passes when the program exits with `expect_exit` (default 0), is not
signalled or timed out, and, if `expect_stdout` is given, stdout equals it
exactly. `diff` is the first differing line, at most 512 escaped JSON bytes.
Failed cases also retain `stderr`, at most 512 escaped JSON bytes per case.
`stderr_status` is `complete`, `truncated`, or `omitted`; passing cases use
`not_retained`. Capture truncation also produces `truncated`. Diffs, stderr,
and the added field framing share the existing 16 KiB diagnostic allowance;
`diffs_omitted` counts diffs shortened by that allowance or their per-case cap.

<!-- claim: symbol-present lab_diagnostic_budget tools/command/native_lab_test_command.c # shared escaped diagnostic allowance -->

## Limits

| Limit | Value |
|---|---|
| Source | one regular `.c` file you own, no symlink, or inline `source` text; at most 256 KiB either way |
| Compile | `-std=c23 -O1 -g -Wall -Wextra -Werror -pedantic`, libc, libm and the install trees named in `deps`, 30 s wall |
| Dependencies | `deps` names at most 8 packages, resolving to at most 16 roots; one package may ship at most 4 static archives |
| Sanitizers | `-fsanitize=address,undefined`; if the toolchain lacks them the receipt says `sanitizer.status:"unavailable"` and the program is built without |
| Captured output | 64 KiB each for stdout and stderr; `*_truncated` is set when more was written |
| Reply output | the registry caps a reply at 64 KiB, so a receipt carries at most 20000 serialized bytes of stdout, 12000 of stderr and 6144 of compiler output (invalid UTF-8 and control bytes other than newline, tab and carriage return become U+FFFD) |
| Run | `timeout_ms` wall (the process group is killed), CPU seconds `timeout_ms/1000 + 2`, 8 MiB stack, 16 MiB files, 64 descriptors, no core files |
| Memory | `mem_mb` as `RLIMIT_AS` for a plain build; for a sanitized build `ASAN_OPTIONS=hard_rss_limit_mb` (ASan reserves terabytes of address space, so `RLIMIT_AS` cannot apply) |
| Scratch disk | the run's working directory is capped at 64 MiB, checked every 20 ms; exceeding it kills the process group and sets `run.disk_exceeded` |
| `max_rss_kb` | peak resident set of the run, floored at the supervisor's resident size at fork (Linux keeps the larger across exec) |

LeakSanitizer is off (it needs ptrace) and sanitizer reports are not
symbolized (the symbolizer needs fork and exec); stack frames print as module
offsets. UBSan reports carry file, line and column without symbolization.

## Installed packages as dependencies

`deps` names installed packages whose headers and static archives the program
may use: an array of at most 8 `publisher/package` names, for example

```
$ z23 lab run --input='{"source":"#include <labcount/labcount.h>\nint main(void){ struct labcount c; labcount_init(&c); return labcount_next(&c) == 1 ? 0 : 1; }\n","deps":["fixture/labcount"]}'
"deps":[{"name":"fixture/labcount","root":"3f0c...9ab1","receipt_id":"8cb2...6bfc"}],
```

Each name resolves to the root active for it under the datadir, and the
package's own dependencies are pulled in the same way, to at most 16 roots.
Before anything compiles, the zcode lifecycle verifies every install tree
against its build receipt. The compile then adds each tree's `include/`
directory ahead of the source, links every archive its receipt declares under
`lib/` in one linker group ahead of `-lm`, and the compile child may read
each install tree and nothing else of the store. The lab receipt lists each
direct and transitive dependency as `{name, root, receipt_id}`. The package
root identifies its source. The receipt ID identifies the installed build,
including its compiler, flags and output hashes. The lab verifies each
install and its current dependency lock before looking up a cached result.
Every refusal below compiles nothing.

| Reply | Cause |
|---|---|
| `LAB_BAD_INPUT` | not an array of at most 8 `publisher/package` names, or names that resolve to more than 16 roots |
| `LAB_DEP_MISSING` | a name, or a package one of them needs, has no active install under the datadir; `error.next_action` quotes the `zcode package add plan` and `zcode package add commit` commands for it |
| `LAB_DEP_INVALID` | an install record is unreadable, its build receipt fails verification, or its dependency lock is stale |

`lab promote` takes no `deps`.

<!-- claim: symbol-present lab_deps_resolve tools/command/lab_deps.c # name resolution, verification and the typed refusals -->
<!-- claim: symbol-present lab_dep_outputs tools/command/lab_deps.c # include directory and archives from the verified receipt -->
<!-- claim: symbol-present lab_json_deps tools/command/lab_deps.c # build receipt ID of each installed dependency -->
<!-- claim: symbol-present receipt_reused tools/command/lab_deps.c # require a current package lock before replay -->

## Confinement

Compile and run children are forked from the node, then apply in order:
own process group, descriptor scrub, scrubbed environment, rlimits,
`no_new_privs`, PID namespace (run child, when permitted), Landlock, seccomp, `execv`. A setup failure travels over a
close-on-exec pipe, so "could not confine" is never confused with "the program
failed".

- Filesystem (Landlock): the program may read and write inside a fresh private
  workdir under `<state>/run/` and nothing else it can write; it may read and
  execute its own binary and `/lib`, `/lib64`, `/usr/lib`, read
  `/etc/ld.so.cache`, `/proc/self`, `/dev/null`, `/dev/urandom`, `/dev/zero`.
  The workdir is not executable. Reading `/etc/passwd` or the home directory is
  denied.
- Syscalls (seccomp): the session deny-set from `platform/modules/platform/include/platform/os_sandbox.h` (socket
  family, ptrace, mount and namespace calls, bpf, modules, keyrings,
  `open_by_handle_at`) kills the process with `SIGSYS`; `fork` and `vfork` are
  denied, `clone` only with `CLONE_THREAD`, so threads work and child
  processes do not; `kill` of pid 0, pid -1 and the supervisor returns `EPERM`.
- Network: none (no socket can be created).
- Signals: where unprivileged user namespaces are allowed, the run child enters
  a fresh PID and user namespace (`os_sandbox_pidns_enter`, identity uid map)
  and no process outside the lab is addressable. Where the host refuses them
  (r1 under AppArmor), a seccomp filter
  (`os_sandbox_seccomp_self_signals_only`) allows `kill` and `tgkill` only at
  the program's own pid, so `raise` and `abort` still work, and answers
  `EPERM` to `tkill`, queued signals, `pidfd_open`, `pidfd_send_signal`,
  `ptrace` and `process_vm_readv/writev`. It also refuses the commands that give a
  descriptor an owner or a signal number (`fcntl` `F_SETOWN`, `F_SETOWN_EX`,
  `F_SETSIG`; `ioctl` `FIOSETOWN`, `SIOCSPGRP`, `TIOCSPGRP`), because a ready
  descriptor otherwise signals its owner. The filter is installed in both
  cases. `/proc` outside the workdir is denied by Landlock.
  `confinement.pidns` and `confinement.signals` report which applied.

The compile child is confined the same way (no network, writable only in its
compile directory and the lab compile cache, and read access to the install
trees named in `deps`) and keeps `fork` and `exec` for the compiler driver.

## State and cache

State lives in `$Z23_LAB_DIR`, else `~/.z23/lab`: `receipts/<root>.json`,
`zcc/` (the in-tree compile cache, `tools/zcc.c`, capped at 64 MB) and
transient `cc/` and `run/` directories removed after each call. The compiler
is `build/bin/zcc cc`; without `zcc` beside the node binary the lab calls `cc`
directly.

The root binds the effective compiler-visible source basename to a SHA3-512
of length-prefixed inputs: source bytes, `sanitize`, `timeout_ms`, `mem_mb`,
the name, package root and build receipt ID of every resolved `deps` package
(nothing when there are none, so a request without deps keeps its root),
and for `run` also
`compile_only`, `stdin` and `args`, or for `test` the
canonical cases. Moving a source without changing that effective basename keeps
the same root. The same root with the same compiler identity
(path, size and mtime of `cc` and `zcc`) is answered from the stored receipt
with `cache.hit:true`, without compiling or running. The cache keys the inputs,
not the program's behavior: a program that reads the clock or a random source is
replayed, not re-run. Pass `fresh:true` to compile and run again.

Changing a build receipt ID changes the lab root even when the package source
is unchanged. Earlier receipts remain available through `lab show`. A receipt
that lacks the build IDs of its dependencies cannot satisfy a new request
with those dependencies. Legacy receipts without dependencies still require
the same effective basename and compiler identity. Test roots retain the `test.diff.v2`
canonical input kind for byte-aware diagnostics and case stderr.

<!-- claim: symbol-present dep_receipt_id tools/command/lab_deps.c # each dependency's exact build participates in the lab root -->
<!-- claim: symbol-present test.diff.v2 tools/command/native_lab_test_command.c # test-only receipt version -->

Receipt replay and compiled-artifact reuse are separate. Changing stdin,
arguments or cases requires a new execution receipt and currently invokes the
compiler again. The lab's compile-and-link command always includes `-lm`
without an explicit library directory, and with `deps` the `-Wl,--start-group`
markers too; zcc cannot account for that library's inputs, forwards the
markers unmodelled, and bypasses caching before compiler probes or
preprocessing. These
invocations count as `bypass`, rather than `unkeyable`, in zcc statistics.
Its working directory and `TMPDIR`
also depend on the execution root. A `cache.hit` receipt therefore does not
demonstrate compiler-cache reuse. One `lab test` request compiles once for all
its cases.

<!-- claim: symbol-present lab_cc_argv tools/command/lab_build.c # lab compile-and-link arguments -->
<!-- claim: symbol-present hash_named_libs tools/zcc.c # unresolved named libraries prevent cache reuse -->

## The one-file agent loop

1. Write `solve.c`.
2. `z23 lab check solve.c --cases=cases.json`: one call from the source to a
   typed verdict and the first thing to fix (`brief.fix`).
3. `z23 lab show <root>` re-reads any receipt without re-running.
4. Go live: `z23 lab live solve.c --cases=cases.json --name=solve
   --version=1.0.0 --key=./publisher.key --stdin='...'` signs it, installs
   it, switches to it and runs it once, in one call.

A program that needs an installed package names it in `deps` and includes
the header as the package ships it (`<package>/<header>.h`); when the package
is not installed, `LAB_DEP_MISSING` quotes the two commands that install it.
See [Installed packages as dependencies](#installed-packages-as-dependencies).

### One call: what `lab check` reduces

`lab check` is `lab test` (or `lab run`, when `cases` is absent) plus the
reduction the loop used to do by hand on every iteration: read
`compile.diagnostics` (line, col, severity, message) and fix by line and
column; run `lab test solve.c --cases=cases.json` until `failed` is 0; treat
`sanitizer.findings > 0` as a bug even when the exit code is 0; then locate
the first failure. Models misread that reduction (a sanitizer finding passes
because `exit_code` is 0; the wrong case is fixed first), so the leaf does it.
It computes exactly what `lab test` computes (same root, same cache, same
stored receipt `zcl.lab_test.v1` or `zcl.lab_run.v1`, so `lab show <root>`
answers and `lab test` consumers see nothing new), then reduces that receipt
in memory. No second compile, no second run, no model. `deps` goes through
that same computation: the installed packages are resolved and verified
before any compile, `LAB_DEP_MISSING` and `LAB_DEP_INVALID` are the same
refusals, the receipt's `deps` array names the roots, and `brief.next`
carries `deps` for the retry.

The reply `zcl.lab_check.v1` carries `root`, `kind`, `file`, `verdict`,
`brief` and `body`:

- `verdict.status` is exactly one of `pass`, `compile_failed`,
  `sanitizer_failed`, `timeout`, `crash` or `case_failed`, under that
  precedence: a compile failure outranks everything; any sanitizer finding
  fails a program that exited 0; a timed-out case outranks a crash; a crash
  outranks a diff. `cases_passed` and `cases_total` are the receipt's `passed`
  and `passed + failed` with cases (a compile failure records every case as
  failed, as `lab test` does), or, without `cases`, 1 when the program ran
  and 0 when it did not. `sanitizer_findings` is the receipt's `findings`. `first`
  is the lab-source `line` and `col` of a compile or sanitizer failure that
  carries one, or the failing case as `case` and `index` (`{}` when neither
  applies; the one run of a request without `cases` is the case `run`).
- `brief.fix` is one deterministic sentence built from the diagnostic or the
  case diff. `brief.at` places it: `line`, `col` and `line_text`, the exact
  source line from the loaded program bounded to 200 bytes and escaped, for
  a compile or sanitizer failure with a location, or `case`, `index` and
  `input` (the case's `stdin` and its `args` as an array of strings, each
  bounded and escaped) for a run failure. `brief.evidence` is the diagnostic
  message, the sanitizer's first report, the case's bounded `diff`, or the
  run's `signal_name`. `brief.next` is exactly one entry,
  `{"command":"lab.check","input":{...}}`: the caller's input document under
  the same keys, so the fix-and-retry pointer is the same call (an inline
  `source` comes back as the placeholder `"<fixed source>"`, since a 256 KiB
  program does not fit beside the receipt in the 64 KiB reply).
- `body` is the full `lab test` (or `lab run`) receipt data member, byte for
  byte as that leaf returns it, for a caller who wants the detail without
  `lab show`.
- A reply the registry's 64 KiB budget (or a caller's smaller one) could not
  carry gives up bulk in named steps, never the verdict: `brief.next[0]`
  first stops echoing `cases` and `stdin` and names them in `carry_over`
  (the caller merges its own request for those keys), then `body` becomes
  `{"ref":"<root>","stored":true}`, which `lab show <root>` answers with the
  stored receipt, and a verdict that fits neither is refused
  `RESPONSE_BUDGET_EXCEEDED` with the cause in the message. Measured: 32
  cases carrying 2.5 KiB of `stdin` each (82795 echoed bytes) were refused
  outright; carried over, the same call answered in about 5.9 KiB with the
  verdict, the whole receipt and
  `"next":[{"command":"lab.check","input":{"file":"tests/fixtures/lab/hello.c","sanitize":false},"carry_over":["cases"]}]`.

The same receipt yields byte-identical `verdict` and `brief`.

A compile failure (inline source; `verdict` and `brief` as returned):

```
"verdict":{"status":"compile_failed","cases_passed":0,"cases_total":0,
           "sanitizer_findings":0,"first":{"line":4,"col":13}},
"brief":{"fix":"Fix line 4, column 13: 'undefined_symbol' undeclared (first use in this function).",
         "at":{"line":4,"col":13,"line_text":"    int x = undefined_symbol;"},
         "evidence":"'undefined_symbol' undeclared (first use in this function)",
         "next":[{"command":"lab.check","input":{"source":"<fixed source>","sanitize":false}}]}
```

A wrong expectation (`adder.c` with `adder_cases.json`; the third case is the
first to fail):

```
"verdict":{"status":"case_failed","cases_passed":3,"cases_total":4,
           "sanitizer_findings":0,"first":{"case":"wrong expectation","index":2}},
"brief":{"fix":"Fix case \"wrong expectation\" (index 2): line 1: expected \"6\\n\" got \"5\\n\".",
         "at":{"case":"wrong expectation","index":2,"input":{"stdin":"2 3\n","args":[]}},
         "evidence":"line 1: expected \"6\\n\" got \"5\\n\"",
         "next":[{"command":"lab.check","input":{"file":"tests/fixtures/lab/adder.c","sanitize":false",
                 "cases":"tests/fixtures/lab/adder_cases.json"}}]}
```

<!-- claim: symbol-present zcl.lab_check.v1 tools/command/native_lab_check_command.c # lab.check reply schema -->

Through MCP (`z23 mcp serve`, no `--checkout` needed) `lab.run`, `lab.test`
and `lab.check` run with `z23_run` and an `idempotency_key` in `input`, for example
`{"path":"lab.run","input":{"file":"/abs/solve.c","idempotency_key":"try-1"}}`;
with `source` the program rides in the same call, for example
`{"path":"lab.run","input":{"source":"#include <stdio.h>\\nint main(void){puts(\"hi\");}\\n","idempotency_key":"try-1"}}`,
so an assistant needs no checkout, file or worktree to get ground truth. The
receipt says `"file":"<inline>"` and the compiler saw `inline.c`. Without the key the call is refused with `IDEMPOTENCY_KEY_REQUIRED`. The key
is not part of the root, so a repeat with a new key still answers from the
stored receipt. `lab.show` is a read and `plugin.call` is a read-effect run of
the current generation, so the adapter runs both. `lab.promote` and `lab.live`
need owner authority (they sign, and `lab.live` also installs and switches),
which the adapter refuses with `MUTATION_REFUSED_OWNER_AUTHORITY`; they are
CLI calls.

A lab file that reads stdin and writes stdout can be packed unchanged as a
one-shot plugin (`z23 plugin pack --interface=2`) and run with `z23 plugin call`;
see [PLUGINS.md](PLUGINS.md#one-shot-plugins-interface-2). `lab promote` does
the whole path from a tested file; `lab live` also takes inline `source` and
ends with the plugin installed, current and run once.

## Promote a lab file to a plugin

`lab promote` turns one C23 file that passes its cases into a signed one-shot
plugin, in this order, and writes nothing to `dir` unless every gate passes:

1. Runs the cases exactly as `lab test` does (fresh, sanitized build). A failed
   case or a compile error refuses with `LAB_PROMOTE_CASES_FAILED`; the message
   names the failed count and `error.next_action` is `z23 lab show <root>`.
2. Builds a release image of the same source with the lab's compiler:
   `-std=c23 -O2 -Wall -Wextra -Werror -pedantic -static-pie`, no sanitizers and
   no `-g`. A failed build refuses with `LAB_PROMOTE_BUILD_FAILED`.
3. Runs every case again against that image through the confined runner that
   `plugin call` uses. Any failure refuses with `LAB_PROMOTE_RELEASE_DISAGREES`.
4. Packs the image as an interface 2 plugin through `plugin pack` with the key
   file you name (`name`, `version` and `key` are required; `cap` and `dir` are
   as for `plugin pack`). The key is only read; nothing is generated or moved.

It signs, so it carries the authority of `plugin pack`, and it installs nothing:
the reply's `next` is the install command. Linux only; other hosts refuse with
`LAB_UNSUPPORTED`. Inputs: `file`, `cases`, `name`, `version`, `key`, `cap`,
`dir`, `sanitize`, `timeout_ms`, `mem_mb` and `include-source`. The receipt
`zcl.lab_promote.v1` carries `root` (of the test run), `cases_passed`,
`release_command`, `release_sha3_512`, `name`, `version`, `manifest`,
`signature`, `generation`, `public_key`; the reply's `next` array names
`plugin.install`.

With `include-source=true`, the command also writes the exact loaded C source
as NAME.c and the effective cases as cases.json in the chosen output directory,
and returns those paths as `source` and `cases`. When the compiler-visible
basename differs from NAME.c, a versioned `compiler-name.txt` also travels with
the source so reproduction uses the same basename. Unmarked files at that
reserved name are preserved; an export that needs the descriptor refuses to
overwrite one. These optional flat members let the existing
`plugin publish --dir` carry everything `plugin reproduce` needs. The default
remains the three pack files. An export I/O failure reports
`LAB_PROMOTE_EXPORT_FAILED` and admits that the signed pack was already
written; it does not claim a reproducible export.

<!-- claim: symbol-present promote_export tools/command/native_lab_promote_command.c # opt-in source and cases export -->

Run on r1 (GCC 14.2.0) with a throwaway `HOME`; the publisher key is added with
`plugin publisher`. `upper.c` upper-cases stdin and `cases.json` is

```
[{"name":"lower","stdin":"abc\n","expect_stdout":"ABC\n"},
 {"name":"mixed","stdin":"Hello, z23\n","expect_stdout":"HELLO, Z23\n"}]
```

```
$ z23 plugin keygen ./publisher.key           # prints public_key
$ z23 plugin publisher <64-hex-public-key>        # appends it to ~/.z23/plugins/publisher_keys
$ z23 lab promote upper.c --cases=cases.json --name=upper --version=1.0.0 \
      --key=./publisher.key --dir=./dist
"data":{"schema":"zcl.lab_promote.v1","root":"0bc5665f...c260","cases_passed":2,
 "release_command":"zcc /usr/bin/x86_64-linux-gnu-gcc-14 -std=c23 -O2 -Wall -Wextra -Werror -pedantic -static-pie upper.c -o upper.c.1760126.bin -lm",
 "release_sha3_512":"779654bf...2602","name":"upper","version":"1.0.0",
 "manifest":"./dist/upper.plugin.json","signature":"./dist/upper.plugin.sig",
 "generation":"e5ff7f8e...9242","public_key":"b65cf7c7...8d15"}
$ z23 plugin install --manifest=./dist/upper.plugin.json     # ok, generation e5ff7f8e...9242
$ z23 plugin switch upper e5ff7f8e...9242                    # ok, current e5ff7f8e...9242
$ z23 plugin call upper --stdin='abc
'
"run":{"ran":true,"exit_code":0,"signal":0,...,"stdout":"ABC\n",...}
```

The plugin's stdout `ABC\n` is the first case's `expect_stdout`, and the
`sha3_512` of the `plugin call` reply equals `release_sha3_512`. Without the
`switch`, `plugin call` refuses with `PLUGIN_NO_GENERATION`. The leaf is
`lab.promote`, owner authority, so a CLI call.

## Go live in one call

`lab live` runs that whole path as one call and ends with the plugin
installed, current and, when you send input, run once:

1. `lab promote`, always with the source and cases exported beside the pack
   (`NAME.c` and `cases.json` in `dir`, as `include-source=true` writes
   them), so `plugin reproduce` has everything. The program may be a `file`
   or inline `source`; `cases`, `name`, `version`, `key`, `cap`, `dir`,
   `sanitize`, `timeout_ms` and `mem_mb` are promote's own.
2. `plugin install` of the manifest the promote receipt names.
3. `plugin switch` to the installed generation.
4. When `stdin` or `args` is given, one `plugin call` of the result.
   `stdin`, `args` and `timeout_ms` are its own, and `timeout_ms` bounds
   every confined run, the cases and the call alike.

Each step is the existing leaf, run in-process on the reply before it, so
every gate, signature check and confinement still decides: a failing case
never reaches the install, and a pack whose signer is not in
`publisher_keys` is written but never installed. The first refusal ends the
call and keeps that leaf's code, message, evidence and next action;
`error.phase` names the stage (`promote`, `install`, `switch` or `call`) and
`error.mutated` admits what the stages before it wrote: nothing before the
install, the signed pack on disk from the install on. A refusal carries no
`data` and no `next`.

<!-- claim: symbol-present lab.live engine/composition/commands/lab.def # registry row -->
<!-- claim: symbol-present zcl_native_handle_lab_live tools/command/native_lab_live_command.c # composes promote, install, switch and call -->
<!-- claim: symbol-present live_promote_input tools/command/native_lab_live_command.c # forces the source and cases export -->

The receipt `zcl.lab_live.v1` carries the promote receipt under `promote`,
`install` with the `generation`, `switch` with `current`, `call` with the
run's `stdout`, `exit_code` and `sha3_512` (or `null` when no run was asked
for), and `name` and `version`; its `next` names `plugin.call` and
`plugin.status`. Linux only, as promote is; other hosts refuse with
`LAB_UNSUPPORTED`.

Run on r1 with a throwaway `HOME`, the same `upper.c`, `cases.json` and
publisher key as above; one call replaces the promote, install, switch and
call lines:

```
$ z23 lab live upper.c --cases=cases.json --name=upper --version=1.0.0 \
      --key=./publisher.key --dir=./dist --stdin=abc
"data":{"schema":"zcl.lab_live.v1",
 "promote":{"schema":"zcl.lab_promote.v1","root":"7c498fc8...0386","cases_passed":2,
  "release_sha3_512":"8362fb17...446b","name":"upper","version":"1.0.0",
  "manifest":"./dist/upper.plugin.json","signature":"./dist/upper.plugin.sig",
  "generation":"238e9cd5...c4b6","public_key":"ba18cfe6...4b91",
  "source":"./dist/upper.c","cases":"./dist/cases.json"},
 "install":{"generation":"238e9cd5...c4b6"},
 "switch":{"current":"238e9cd5...c4b6"},
 "call":{"stdout":"ABC","exit_code":0,"sha3_512":"8362fb17...446b"},
 "name":"upper","version":"1.0.0"},
"next":[{"command":"plugin.call","input":{"name":"upper"},"reason":"run the current generation once"},
        {"command":"plugin.status","input":{"name":"upper"},"reason":"read the current generation"}]
```

`install.generation` is `switch.current`, `call.sha3_512` is the promote's
`release_sha3_512`, and `dir` holds the three pack files beside `upper.c` and
`cases.json`. The call's stdout is `ABC` without the newline because
`--stdin=abc` has none; the cases, which send `abc\n`, saw `ABC\n`. Without
`--stdin` or `--args` the reply is the same with `"call":null`.

The same call with the program inline, as one JSON document:

```
$ z23 lab live --input='{"source":"#include <ctype.h>\n#include <stdio.h>\nint main(void){int c;while((c=getchar())!=EOF)putchar(toupper(c));return 0;}\n",
  "cases":[{"name":"lower","stdin":"abc\n","expect_stdout":"ABC\n"}],
  "name":"inl","version":"0.1.0","key":"./publisher.key","dir":"./dist2","stdin":"hi\n"}'
"promote":{"root":"1d7df2cc...7c8","cases_passed":1,"generation":"95d51e52...6ff7",
  "release_sha3_512":"7d8e3269...e601","source":"./dist2/inl.c","cases":"./dist2/cases.json",...}
"call":{"stdout":"HI\n","exit_code":0,...}
```

`inl.c` is the inline text, written for `plugin reproduce`; because it compiled
under another basename, `compiler-name.txt` travels with it, as above.

## Peer verification over the swarm

`build/bin/z23-lab-peer` (source `tools/lab_peer.c`) turns the P2P candidate
exchange into a loop between independent labs. It only composes existing
leaves: `dev land send` / `reverify_offer` / `qualify_offer` and `fleet bundle
offer` / `fetch` and `fleet board post` / `list`. It adds no store, wire format
or quorum rule, and it never executes fetched bytes itself (only
`reverify_offer` builds offered code, under local policy). Each run prints one
`zcl.lab_peer.v1` JSON document and exits 0 when it completed, 1 when it
stopped on a typed code (an unreadable or unwritable state file, a failed board
listing, a refused offer), 2 on a usage error. `--z23=` and `--z23dev=` name
the two programs. `offer` is idempotent: a rerun after a partial run reuses the
earlier send and any matching board post. Board listings follow the list cursor
up to a fixed page cap and report `"truncated":true` if it was hit.

What the `lab_peer` test group proves with the real binaries, between two
isolated nodes (separate home, signer key, checkout and state directory):
`offer` bundles a commit and writes its manifest, the second node re-checks
and signs a receipt that verifies on it, a bundle with one flipped byte is
refused `OFFER_SHA_MISMATCH` with no receipt, and the first node refuses the
second node's receipt as an unknown signer. The swarm and the board are fakes
there (`fleet bundle` accepts only an onion peer), and `verify` and `collect`
run only against fakes: a counting receipt needs `reverify_offer` and a signer
on the dev binary's `signers.allow`, so that loop is not yet shown end to end.

```
z23-lab-peer offer   --lane=DIR --commit=SHA --state=DIR [--room=lab] [--agent=NAME]
z23-lab-peer verify  --state=DIR --repo=DIR --authors=FILE [--room=lab] [--max=N]
z23-lab-peer collect --state=DIR [--room=lab] [--require=1]
```

- `offer` bundles the reviewed commit from the lane worktree, offers it on the
  Tor package swarm and posts `lab-offer v1 root=<hex> size=<n> onion=<onion>
  offer=<manifest>` as kind `offer` in public room `lab` (a post over the
  board's 2048-byte text cap is refused, not posted). One row per offer goes to
  `offers.tsv` in the state directory.
- `verify` reads the room, and for each offer from a key in the authors file
  (one 64-hex key per line) that is unexpired, strictly well-formed and not in
  `handled.tsv` in the state directory: fetches the bundle, runs `reverify_offer` in a scratch
  worktree of `--repo`, and posts `lab-receipt v1 offer=<id> verdict=ok
  receipt=<json>` (or `verdict=refused code=<CODE>`) as kind `result` with
  `ref` = the offer post. A failed fetch is retried on later runs, three
  attempts in all.
- `collect` gathers the `verdict=ok` receipts answering each `offers.tsv` row
  into `receipts/` in the state directory, runs `qualify_offer`, and writes
  `qualified.tsv` there, one upserted row per offer post (post id, lane, commit,
  verdict, qualified count, signers,
  rejected codes).

Shadow mode: `collect` only counts. It never submits to, or changes, the land
queue; landing stays a separate, reviewed `dev land submit`.

## Measured latency

2026-10-18 on r1 (AMD Ryzen 9 7950X3D, GCC 14.2.0, Linux 6.8.0-139, load
average about 13 from other workers). Smallest of three consecutive runs of
`build/bin/z23-dev lab run`; `fresh` bypasses receipt replay, and `cold` starts
from an empty lab state directory. These timings do not establish compiled-artifact
cache hits. Times are the receipt's own
`elapsed_us`; the last column is the `time` of the CLI process for a cached
reply, which is node start-up.

| Program | Build | Cold | Fresh | Cached reply | CLI wall, cached |
|---|---|---|---|---|---|
| `hello.c` (6 lines) | sanitizers | 188 ms | 55 ms | 0.14 ms | 25 ms |
| `hello.c` | plain | 115 ms | 45 ms | 0.14 ms | 16 ms |
| `workload.c` (567 lines) | sanitizers | 297 ms | 223 ms | 0.22 ms | 24 ms |
| `workload.c` | plain | 190 ms | 119 ms | 0.23 ms | 14 ms |

Compile dominates; the confined run is 1 to 14 ms. The first run on a cold
host measured 1.2 s for sanitized hello while another worker was building.
