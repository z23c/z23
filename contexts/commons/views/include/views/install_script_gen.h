/* Auto-generated from platform/packaging/install/install_from_source.sh -- do not edit.
 * Regenerate: make templates */

#ifndef ZCL_VIEWS_INSTALL_SCRIPT_GEN_H
#define ZCL_VIEWS_INSTALL_SCRIPT_GEN_H

static const char INSTALL_FROM_SOURCE_SH_0[] =
    "#!/bin/sh\n# Copyright 2026 Rhett Creighton - Apache License 2.0\n# /install.sh source build. POS"
    "IX sh: never reads stdin, never names $0.\n# The server rewrites __Z23_PIN__; empty means build m"
    "ain.\n\nset -euf\nREPO_URL=\"https://github.com/z23c/z23.git\"\nSRC=\"${Z23_SRC:-$HOME/z23}\"\nZ2"
    "3_PIN=\"__Z23_PIN__\"\n\ndie() { say \"$*\"; exit 2; }\nsay() {\n    echo \"install_from_source: "
    "$*\" >&2\n}\nmissing() {\n    say \"missing required command: $1\"\n    if [ \"$(uname -s 2>/dev/"
    "null)\" = Darwin ]; then hint=\"xcode-select --install\"\n    elif command -v apt >/dev/null 2>&1"
    "; then hint=\"sudo apt install git make clang\"\n    elif command -v dnf >/dev/null 2>&1; then hi"
    "nt=\"sudo dnf install git make clang\"\n    elif command -v pacman >/dev/null 2>&1; then hint=\"s"
    "udo pacman -S git make clang\"\n    else hint=\"install git, make and a C23 compiler with your pa"
    "ckage manager\"\n    fi\n    die \"Try: $hint\"\n}\n\nTMPLOG=$(mktemp \"${TMPDIR:-/tmp}/z23-insta"
    "ll.XXXXXX\") || die \"cannot create a temporary log file\"\nLOG=\"$TMPLOG\"\ntrap '[ -n \"${PROBE"
    ":-}\" ] && rm -rf -- \"$PROBE\" || true; [ -n \"${TMPLOG:-}\" ] && rm -f -- \"$TMPLOG\" || true' "
    "EXIT\nPROBE=$(mktemp -d \"${TMPDIR:-/tmp}/z23-cc.XXXXXX\") || die \"cannot create a working direc"
    "tory to probe the C compiler\"\n\nrun() {\n    \"$@\" >>\"$LOG\" 2>&1 </dev/null || {\n        sa"
    "y \"FAILED: $*\"\n        say \"last 20 lines of the log:\"\n        tr '\\r' '\\n' <\"$LOG\" | t"
    "ail -n 20 >&2\n        [ \"$LOG\" = \"$TMPLOG\" ] || say \"full log: $LOG\"\n        exit 1\n    "
    "}\n}\n\nsay \"1/4 Checking tools (git, make, a C23 compiler)...\"\ncommand -v git >/dev/null 2>&1"
    " || missing git\ncommand -v make >/dev/null 2>&1 || missing make\ncc_ok=\"\"\nprintf 'int main(vo"
    "id){return 0;}\\n' >\"$PROBE/probe.c\"\nfor candidate in cc gcc clang; do\n    if \"$candidate\" "
    "-std=c23 -o \"$PROBE/probe\" \"$PROBE/probe.c\" \\\n            >/dev/null 2>&1 </dev/null; then\n"
    "        cc_ok=\"$candidate\"\n        break\n    fi\ndone\nrm -rf \"$PROBE\"\n[ -n \"$cc_ok\" ] |"
    "| missing \"a C compiler (cc, gcc, or clang) accepting -std=c23\"\n\nif [ -d \"$SRC\" ]; then\n  "
    "  [ -d \"$SRC/.git\" ] ||\n        die \"$SRC exists and is not a z23 git clone; set Z23_SRC to p"
    "ick another path\"\n    url=$(git -C \"$SRC\" remote get-url origin 2>/dev/null || echo \"\")\n  "
    "  case \"$url\" in\n    \"$REPO_URL\" | \"${REPO_URL%.git}\") ;;\n    *) die \"$SRC is a git clon"
    "e of '$url', not $REPO_URL; set Z23_SRC to pick another path\" ;;\n    esac\n    say \"2/4 Gettin"
    "g the source: updating the existing clone in $SRC...\"\n    if [ -n \"$Z23_PIN\" ] &&\n        [ "
    "\"$(git -C \"$SRC\" rev-parse --is-shallow-repository 2>/dev/null || echo false)\" = true ]\n    "
    "then\n        run git -C \"$SRC\" fetch --unshallow origin \"+refs/heads/*:refs/remotes/origin/*\""
    "\n    else\n        run git -C \"$SRC\" fetch origin\n    fi\nelse\n    say \"2/4 Getting the sou"
    "rce: cloning $REPO_URL into $SRC...\"\n    if [ -n \"$Z23_PIN\" ]; then\n        run git "
    "clone \"$REPO_URL\" \"$SRC\"\n    else\n        run git clone --depth 1 \"$REPO_URL\" \"$SRC\"\n "
    "   fi\nfi\n\nif [ -n \"$Z23_PIN\" ]; then\n    echo \"checking out pinned commit $Z23_PIN\" >>\"$"
    "LOG\"\n    run git -C";
static const char INSTALL_FROM_SOURCE_SH_1[] =
    " \"$SRC\" checkout \"$Z23_PIN\"\nelse\n    echo \"no commit pin was served; building main instead"
    "\" >>\"$LOG\"\n    run git -C \"$SRC\" checkout main\n    run git -C \"$SRC\" pull --ff-only orig"
    "in main\nfi\n\nmkdir -p \"$SRC/build\" || die \"cannot create $SRC/build\"\ncat \"$LOG\" >>\"$SRC"
    "/build/install.log\"\nrm -f \"$TMPLOG\"\nLOG=\"$SRC/build/install.log\"\n\njobs=$(getconf _NPROCE"
    "SSORS_ONLN 2>/dev/null || echo 2)\nsay \"3/4 Building (several minutes the first time; full outpu"
    "t: $LOG)...\"\nrun env CC=\"$cc_ok\" make -C \"$SRC\" setup\nrun env CC=\"$cc_ok\" make -C \"$SRC"
    "\" -j\"$jobs\" z23\n\nBIN=\"${Z23_BIN_DIR:-$HOME/.local/bin}\"\nif mkdir -p \"$BIN\"; then\n    l"
    "ink=\"$BIN/z23\"\n    [ -L \"$link\" ] && rm -f \"$link\"\n    SRC_ABS=\"$(CDPATH= cd -- \"$SRC\""
    " && pwd)\"\n    [ -e \"$link\" ] || ln -s \"$SRC_ABS/build/bin/z23\" \"$link\"\nfi\n\nsay \"4/4 D"
    "one\"\ncase \":${PATH:-}:\" in *\":$BIN:\"*) ;;\n*) echo \"PATH:    export PATH=\\\"$BIN:\\$PATH\\"
    "\"\" ;;\nesac\nprintf '\\n90-second quickstart (look for Hello, world!):\\n  z23 doctor\\n  z23 l"
    "ab run --demo\\n\\n'\necho \"Source:  $SRC\"\necho \"Binary:  $SRC/build/bin/z23\"\necho \"Start:"
    "   (cd \\\"$SRC\\\" && build/bin/z23)\"\necho \"Check:   (cd \\\"$SRC\\\" && build/bin/z23 status"
    ")   # in a second terminal\"\necho \"Log:     $LOG\"\necho \"Next steps: https://z23.sh/start\"\n"
    "echo \"Want to contribute? Read .github/CONTRIBUTING.md in $SRC, then post a claim in board room "
    "contrib (https://z23.sh/start).\"\n";

static char _INSTALL_FROM_SOURCE_SH_buf[4359];
__attribute__((unused))
static const char *INSTALL_FROM_SOURCE_SH_get(void) {
    size_t off = 0;
    size_t l0 = __builtin_strlen(INSTALL_FROM_SOURCE_SH_0);
    __builtin_memcpy(_INSTALL_FROM_SOURCE_SH_buf + off, INSTALL_FROM_SOURCE_SH_0, l0); off += l0;
    size_t l1 = __builtin_strlen(INSTALL_FROM_SOURCE_SH_1);
    __builtin_memcpy(_INSTALL_FROM_SOURCE_SH_buf + off, INSTALL_FROM_SOURCE_SH_1, l1); off += l1;
    _INSTALL_FROM_SOURCE_SH_buf[off] = 0;
    return _INSTALL_FROM_SOURCE_SH_buf;
}
#define INSTALL_FROM_SOURCE_SH (INSTALL_FROM_SOURCE_SH_get())

#endif
