/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tail of node CLI help output (`args_print_usage_tail()`), split out of
 * args.c so option-parsing logic stays well under the file-size ceiling.
 */

#include "args_network_internal.h"
#include <stdio.h>

void args_print_usage_tail(const char *prog)
{
    printf("  -utxomirror=auto|off  Derived UTXO mirror policy (default: auto)\n");
    printf("  -bodyhistorybackfill=throttled|off|normal  Below-tip body policy\n");
    printf("                      (default: throttled; forward work always wins)\n");
    printf("  -legacyoracle=off|auto  Co-located legacy oracle policy (default: auto)\n");
    printf("  -nolegacyimport     Do not auto-read/link ~/.zclassic during boot\n");
    printf("  -flysync            New empty datadir: install a rung bundle, sync only above it\n");
    printf("  -flysync-auto       Use FlySync on an empty datadir, otherwise normal sync\n");
    printf("  -packagehost=0|1    Host ZCODE package content from <datadir>/zcode\n");
    printf("                      (default 0, hosting off; local store only). With 1 the\n");
    printf("                      onion identity is stable (like -onion-persist) so peers\n");
    printf("                      can fetch from it; -onion-persist=0 opts out.\n");
    printf("  -noisetransport        Enable authenticated Noise XX peer transport\n");
    printf("                      (required for the ZCODE DHT; default off)\n");
    printf("  -v2transport        Deprecated alias for -noisetransport\n");
    printf("  -terminalshell=PATH Absolute path of the shell binary granted to\n");
    printf("                      paired-machine confined terminals (default:\n");
    printf("                      none; terminal OPENs are refused\n");
    printf("                      confinement-unavailable without it)\n");
    printf("  -meshstatusplugins  Add installed plugin names and generation prefixes to the\n");
    printf("                      signed mesh-status capsule every paired machine can\n");
    printf("                      read (default off)\n");
    printf("  -meshvpn=0|1        Auto-start the Mesh VPN loopback SOCKS5 proxy (and\n");
    printf("                      optional TUN) on node boot (default off)\n");
    printf("  -meshvpn-port=<n>   Loopback SOCKS5 listen port for -meshvpn=1 (default 0,\n");
    printf("                      OS-assigned ephemeral port on 127.0.0.1)\n");
    printf("  -meshvpn-tun=0|1    With -meshvpn=1, also attempt /dev/net/tun attachment\n");
    printf("                      (degrades cleanly to socks5_only without privileges)\n");
    printf("  -meshvpn-ifname=IF  Optional TUN interface name for -meshvpn-tun=1\n");
    printf("  -terminalallowowner=<64hex> Allow one local owner-key pairing to open a confined terminal.\n");
    printf("  -terminalacceptunconfined\n");
    printf("                      Windows only: let the terminal lane run the\n");
    printf("                      shell as the node's own user, with all of its\n");
    printf("                      rights (default off; refused on other platforms)\n");
    printf("  -terminalmaxbytesout=<n>\n");
    printf("                      Screen bytes one confined terminal may send before\n");
    printf("                      it is ended byte-limit (default 1073741824; range\n");
    printf("                      1048576..68719476736; else the default)\n");
    printf("  -packagequota=<n>   Package store quota in bytes (default 10737418240;\n");
    printf("                      20%% pins / 40%% hot / 30%% rare / 10%% staging)\n");
    printf("  -confine            After boot reaches activation-ready, apply strict\n");
    printf("                      kernel confinement: Landlock (read+write under the\n");
    printf("                      datadir, read-only for the few extra paths the node\n");
    printf("                      opens) + a seccomp-BPF ALLOW-list whose default\n");
    printf("                      action is KILL_PROCESS, so a network-facing parser\n");
    printf("                      compromise cannot touch keys/files outside the\n");
    printf("                      datadir and any unexpected syscall kills the\n");
    printf("                      process loudly. Default OFF; flipping the default\n");
    printf("                      is a later soak decision. Degrades (logs + skips)\n");
    printf("                      on kernels without Landlock/seccomp; an apply\n");
    printf("                      failure runs UNCONFINED and raises the named\n");
    printf("                      blocker 'confine.apply_failed' rather than\n");
    printf("                      half-applying. Mutually exclusive with\n");
    printf("                      -sandbox=steady.\n");
    printf("  -confine=serving    Same as -confine, but the seccomp allow-list\n");
    printf("                      also covers the socket family (socket/bind/\n");
    printf("                      listen/accept/connect/send*/recv*/\n");
    printf("                      get|setsockopt/shutdown/select) so a node\n");
    printf("                      actively doing P2P/HTTPS/onion I/O is not\n");
    printf("                      SIGSYS-killed at its first accept()/recv()/\n");
    printf("                      connect() after entering confinement. Plain\n");
    printf("                      -confine deliberately omits sockets and\n");
    printf("                      suits a status/storage-only steady state.\n");
    printf("  -hotswap-activate   Arm Tier-1 live hot-swap ACTIVATION (dev only;\n");
    printf("                      also needs ZCL_HOTSWAP_ACTIVATE=1 and the exact\n");
    printf("                      ~/.zclassic-c23-dev datadir; canonical refused).\n");
    printf("  -buildworker[=0|1]  Opt in to confined C23 compile work and advertise\n");
    printf("                      it to package peers (bare flag or =1; =0 clears).\n");
    printf("                      Independent proof also needs -packagehost=1.\n");
    printf("  -allow-plaintext-wallet  Create a new wallet UNENCRYPTED at rest\n");
    printf("                      (loud opt-in; otherwise set ZCL_WALLET_PASSPHRASE\n");
    printf("                      or first-run wallet creation refuses).\n");
    printf("  -wallet-no-phrase-backup  Create a first-run wallet with NO recovery\n");
    printf("                      phrase when stdout is not a terminal (the words\n");
    printf("                      would only reach node.log). Nothing is printed and\n");
    printf("                      no phrase is drawn; back it up as a file instead.\n");
    printf("  -db-backup-before-migrate  Copy node.db to node.db.schema<N>.bak\n");
    printf("                      beside it before this boot applies any BREAKING\n");
    printf("                      schema step (default OFF: node.db is routinely\n");
    printf("                      too large to casually double; opt in for one\n");
    printf("                      upgrade you want a rollback copy of). Refuses to\n");
    printf("                      start the migration if free space is short.\n");
    printf("  -backfill-nullifiers  One-shot owner-gated C-3 nullifier history backfill\n");
    printf("  -spend-after-checkpoint  Phone only (default OFF): z_sendmany may spend\n");
    printf("                      funds received after the snapshot point when the\n");
    printf("                      compiled checkpoint is re-verified at send time.\n");
    printf("  -enforce-sapling-root  Reject ANY hashFinalSaplingRoot mismatch\n");
    printf("                      (default OFF: only all-zeros is rejected).\n");
    printf("                      DO NOT use on the live node until a full-history\n");
    printf("                      replay confirms zero false-rejects (h=478544).\n");
    printf("  -enforce-coinbase-maturity  Reject a live-path spend of a coinbase\n");
    printf("                      output younger than 100 blocks (default OFF).\n");
    printf("                      DO NOT use on the live node until a full-history\n");
    printf("                      replay confirms zero false-rejects (h=478544).\n");
    printf("  -enforce-turnstile  Refuse a block that drives the Sprout/Sapling pool\n");
    printf("                      negative (ZIP-209; default OFF = shadow, warn only).\n");
    printf("                      DO NOT use on the live node until a datadir-copy\n");
    printf("                      replay confirms zero false-rejects (h=478544).\n");
    printf("  -enforce-checkdatasig-sigops  Count OP_CHECKDATASIG toward the\n");
    printf("                      per-block sigop ceiling in connect_block (default OFF).\n");
    printf("                      DO NOT use on the live node until a full-history\n");
    printf("                      replay confirms zero false-rejects (h=478544).\n");
    printf("  -rebuildfromlog     Rebuild block index + tip from the event-log\n");
    printf("                      projection (cold-start opt-in)\n");
    printf("  -bench              Run all five user benchmark probes\n");
    printf("  -bench-crypto-verify Bench Groth16 + Equihash-200,9 consensus verify (ns/op)\n");
    printf("  -bench-crypto-vs-rust Bench every consensus crypto primitive vs pinned Rust (ns/op)\n");
    printf("  -bench-regress      Fail if bench-history numeric rows regress >20%%\n");
    printf("  --decrypt-wallet-backup <src.enc> <dst.sqlite>\n");
    printf("                      Restore an encrypted wallet backup (password\n");
    printf("                      from WALLET_BACKUP_PASSWORD)\n");
    printf("  -help               This help\n\n");
    printf("RPC examples:\n");
    printf("  %s getblockcount\n", prog);
    printf("  %s getbalance\n", prog);
    printf("  %s z_gettotalbalance\n", prog);
    printf("  %s chainview 100 5\n", prog);
    printf("  %s z_sendmany \"zs1...\" '[{\"address\":\"zs1...\",\"amount\":0.001}]'\n", prog);
}
