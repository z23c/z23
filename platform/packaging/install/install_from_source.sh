#!/bin/sh
# Copyright 2026 Rhett Creighton - Apache License 2.0
# /install.sh source build. POSIX sh: never reads stdin, never names $0.
# The server rewrites __Z23_PIN__; empty means build main.

set -euf
REPO_URL="https://github.com/z23c/z23.git"
SRC="${Z23_SRC:-$HOME/z23}"
Z23_PIN="__Z23_PIN__"

die() { say "$*"; exit 2; }
say() {
    echo "install_from_source: $*" >&2
}
missing() {
    say "missing required command: $1"
    if [ "$(uname -s 2>/dev/null)" = Darwin ]; then hint="xcode-select --install"
    elif command -v apt >/dev/null 2>&1; then hint="sudo apt install git make clang"
    elif command -v dnf >/dev/null 2>&1; then hint="sudo dnf install git make clang"
    elif command -v pacman >/dev/null 2>&1; then hint="sudo pacman -S git make clang"
    else hint="install git, make and a C23 compiler with your package manager"
    fi
    die "Try: $hint"
}

TMPLOG=$(mktemp "${TMPDIR:-/tmp}/z23-install.XXXXXX") || die "cannot create a temporary log file"
LOG="$TMPLOG"
trap '[ -n "${PROBE:-}" ] && rm -rf -- "$PROBE" || true; [ -n "${TMPLOG:-}" ] && rm -f -- "$TMPLOG" || true' EXIT
PROBE=$(mktemp -d "${TMPDIR:-/tmp}/z23-cc.XXXXXX") || die "cannot create a working directory to probe the C compiler"

run() {
    "$@" >>"$LOG" 2>&1 </dev/null || {
        say "FAILED: $*"
        say "last 20 lines of the log:"
        tr '\r' '\n' <"$LOG" | tail -n 20 >&2
        [ "$LOG" = "$TMPLOG" ] || say "full log: $LOG"
        exit 1
    }
}

say "1/4 Checking tools (git, make, a C23 compiler)..."
command -v git >/dev/null 2>&1 || missing git
command -v make >/dev/null 2>&1 || missing make
cc_ok=""
printf 'int main(void){return 0;}\n' >"$PROBE/probe.c"
for candidate in cc gcc clang; do
    if "$candidate" -std=c23 -o "$PROBE/probe" "$PROBE/probe.c" \
            >/dev/null 2>&1 </dev/null; then
        cc_ok="$candidate"
        break
    fi
done
rm -rf "$PROBE"
[ -n "$cc_ok" ] || missing "a C compiler (cc, gcc, or clang) accepting -std=c23"

if [ -d "$SRC" ]; then
    [ -d "$SRC/.git" ] ||
        die "$SRC exists and is not a z23 git clone; set Z23_SRC to pick another path"
    url=$(git -C "$SRC" remote get-url origin 2>/dev/null || echo "")
    case "$url" in
    "$REPO_URL" | "${REPO_URL%.git}") ;;
    *) die "$SRC is a git clone of '$url', not $REPO_URL; set Z23_SRC to pick another path" ;;
    esac
    say "2/4 Getting the source: updating the existing clone in $SRC..."
    if [ -n "$Z23_PIN" ] &&
        [ "$(git -C "$SRC" rev-parse --is-shallow-repository 2>/dev/null || echo false)" = true ]
    then
        run git -C "$SRC" fetch --unshallow origin "+refs/heads/*:refs/remotes/origin/*"
    else
        run git -C "$SRC" fetch origin
    fi
else
    say "2/4 Getting the source: cloning $REPO_URL into $SRC..."
    if [ -n "$Z23_PIN" ]; then
        run git clone "$REPO_URL" "$SRC"
    else
        run git clone --depth 1 "$REPO_URL" "$SRC"
    fi
fi

if [ -n "$Z23_PIN" ]; then
    echo "checking out pinned commit $Z23_PIN" >>"$LOG"
    run git -C "$SRC" checkout "$Z23_PIN"
else
    echo "no commit pin was served; building main instead" >>"$LOG"
    run git -C "$SRC" checkout main
    run git -C "$SRC" pull --ff-only origin main
fi

mkdir -p "$SRC/build" || die "cannot create $SRC/build"
cat "$LOG" >>"$SRC/build/install.log"
rm -f "$TMPLOG"
LOG="$SRC/build/install.log"

jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
say "3/4 Building (several minutes the first time; full output: $LOG)..."
run env CC="$cc_ok" make -C "$SRC" setup
run env CC="$cc_ok" make -C "$SRC" -j"$jobs" z23

BIN="${Z23_BIN_DIR:-$HOME/.local/bin}"
if mkdir -p "$BIN"; then
    link="$BIN/z23"
    [ -L "$link" ] && rm -f "$link"
    SRC_ABS="$(CDPATH= cd -- "$SRC" && pwd)"
    [ -e "$link" ] || ln -s "$SRC_ABS/build/bin/z23" "$link"
fi

say "4/4 Done"
case ":${PATH:-}:" in *":$BIN:"*) ;;
*) echo "PATH:    export PATH=\"$BIN:\$PATH\"" ;;
esac
printf '\n90-second quickstart (look for Hello, world!):\n  z23 doctor\n  z23 lab run --demo\n\n'
echo "Source:  $SRC"
echo "Binary:  $SRC/build/bin/z23"
echo "Start:   (cd \"$SRC\" && build/bin/z23)"
echo "Check:   (cd \"$SRC\" && build/bin/z23 status)   # in a second terminal"
echo "Log:     $LOG"
echo "Next steps: https://z23.sh/start"
echo "Want to contribute? Read .github/CONTRIBUTING.md in $SRC, then post a claim in board room contrib (https://z23.sh/start)."
