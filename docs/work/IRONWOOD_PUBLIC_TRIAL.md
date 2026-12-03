<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->

# Ironwood experimental testnet

**Public launch is on hold.** Use disposable wallets, separate data directories and loopback RPC for rehearsal.

## Prepare, launch and rejoin

1. **Prepare offline.** Record the landed build, signed carrier and seed package, network identity, rule revisions and fork parent (mainnet height and hash). Rehearse inherited balances, cross-network replay rejection, faucet funding and wallet confirmation from a clean installation. Keep the results with that exact release.
2. **Start a new public trial.** At launch, compare the chosen recent parent on independent nodes. If the parent changes, qualify the inherited state at the new hash. Publish the pinned configuration and start one qualified seed at a time. Check discovery and a confirmed faucet payment from a separate network before announcing availability.
3. **Restart the trial.** Reopen the same profile and data directory. Verify the saved network identity and fork parent, then check the tip against a peer at a common height. A new fork parent creates a new network generation.
4. **Connect the Windows wallet to a private trial.** Start the Release2 node with its separate data directory. In the C23 wallet choose **Edit → Wallet connection → Try Ironwood testnet**, or launch `z23-wallet.exe --node=ironwood-testnet`. The wallet verifies the RPC chain `ironwood-rel2` and its genesis before displaying wallet data in read-only mode. Choose **Return to launch settings** to restore the original connection.

On Windows node build `dc6692a054`, the isolated Release2 node reported one header and zero applied blocks. Its height-one hash was unavailable. The wallet selector uses a local node. Joining a public trial still requires a published generation, independently verified peer discovery and a confirmed faucet payment.

The commands below exercise the private profile.

## Prepare and identify the release

Match the executable to its native landing receipt. Obtain the trusted ZRS1 pair pins for both releases independently. Use a qualified CLI that accepts a release path and the `require_pq` boolean for `ops slot install`. Do not continue if either signature or root check fails.

The executable carrier and seed package have separate roots and release documents. Verify the carrier document against its executable root. Admit the executable and license into a fresh private CAS with `zcode release artifact admit`, using the carrier labels and expected digests, or fetch the exact signed root into it. Compare the admitted root with the verified executable root. Keep release-signing state in a different directory from the CAS. Check out the carrier; checkout does not run it.

```sh
z23 zcode release verify --datadir="$verify_dir" --file="$binary_doc" --pin_file="$binary_pin_file" --package_root="$binary_root"
z23 zcode package checkout --datadir="$binary_store" --root="$binary_root" --destination="$binary_checkout"
sha256sum "$binary_checkout/bin/program"
z23 ops slot install --datadir="$binary_store" --release="$binary_doc" --from="$binary_checkout/bin/program" \
  --member=bin/program --name=ironwood-trial --package_root="$binary_root" --pin_file="$binary_pin_file" \
  --require_pq=true --dry_run=true
```

Compare the checksum with the authenticated release evidence. The dry run verifies the pair pin, package membership and bytes; it does not install or activate the node.

For this Linux rehearsal, capture one or two canonical IPv4 `address:port` lines from the seed package. Use an owner-private snapshot with no concurrent writer. The following commands reconstruct the exact member from the captured lines, inspect both members and verify the seed release with its own pin. A missing newline, malformed endpoint or additional line refuses. Keep the saved arguments in the same shell until node startup.

```sh
set -eu
: "${seed_dir:?}" "${seed_doc:?}" "${seed_pin_file:?}" "${seed_root:?}" "${verify_dir:?}"
umask 077
seed_snapshot=$(mktemp -d "$verify_dir/seed-snapshot.XXXXXXXX")
seed_receipts=$(mktemp -d "$verify_dir/seed-receipts.XXXXXXXX")
cp "$seed_dir/MANIFEST.sha256" "$seed_dir/selected-manifest.json" "$seed_snapshot/"
if [ -f "$seed_dir/test-seed-identity.json" ]; then
  cp "$seed_dir/test-seed-identity.json" "$seed_snapshot/"
fi
{
  IFS= read -r first || exit 1
  second=
  IFS= read -r second || test -z "$second"
} < "$seed_dir/seed-peers.txt"
if [ -n "$second" ]; then
  printf "%s\n" "$first" "$second" > "$seed_snapshot/seed-peers.txt"
else
  printf "%s\n" "$first" > "$seed_snapshot/seed-peers.txt"
fi
cmp "$seed_dir/seed-peers.txt" "$seed_snapshot/seed-peers.txt"
awk -F: '
  NF != 2 || $2 !~ /^[0-9]+$/ || $2 ~ /^0/ || $2 + 0 > 65535 { exit 1 }
  split($1, octet, ".") != 4 { exit 1 }
  { for (i = 1; i <= 4; i++)
      if (octet[i] !~ /^[0-9]+$/ || (length(octet[i]) > 1 && octet[i] ~ /^0/) || octet[i] + 0 > 255) exit 1 }
' "$seed_snapshot/seed-peers.txt"
z23 ops release inspect --release_dir="$seed_snapshot" --member=seed-peers.txt > "$seed_receipts/seed-check.json"
z23 ops release inspect --release_dir="$seed_snapshot" --member=selected-manifest.json > "$seed_receipts/catalog-check.json"
test "$(jsonq get data.package_root < "$seed_receipts/seed-check.json")" = "$seed_root"
test "$(jsonq get data.package_root < "$seed_receipts/catalog-check.json")" = "$seed_root"
z23 zcode release verify --datadir="$verify_dir" --file="$seed_doc" --pin_file="$seed_pin_file" --package_root="$seed_root" > "$seed_receipts/signature-check.json"
test "$(jsonq get data.valid < "$seed_receipts/signature-check.json")" = true
test "$(jsonq get data.pq_verified < "$seed_receipts/signature-check.json")" = true
set -- "-connect=$first"
if [ -n "$second" ]; then set -- "$@" "-connect=$second"; fi
```

The manifest check binds the complete reconstructed file, including line order and newlines, to the signed root. Start the node from this shell with `"$@"`; do not reopen the source seed file. Use the inspected `"$seed_snapshot/selected-manifest.json"` for the profile catalog. Check that both endpoints and the selected profile belong to this rehearsal before use. This recipe handles one or two IPv4 endpoints; it does not authenticate the peer itself.

Start each node with the following private profile. Choose a fresh parent directory and unused ports. Let the node create its profile marker. After the missing-catalog refusal, place the verified [selected manifest](../../tests/fixtures/ironwood/selected-manifest.json) in the profile's `ballots/<catalog-digest>.json` and restart. The file SHA3-256 is `2ab8c84b459c331e946a5848f9a84ed9df5e6c908388d170669c683c47c2b8b5`.

```text
-testnet-profile=ironwood-release2
-datadir=<fresh-private-parent>
-testballotcatalog=bb447e1ae3827c976f4ff08a5b5ac7379fa486ce1bc13480f3e9db7e0dc733af
```

Set `profile_dir` to the resulting `ironwood-release2` child. Default P2P and RPC ports are 28133 and 28123. Verify RPC chain `ironwood-rel2` and the genesis hash in the recipe below. The earlier `ironwood` rehearsal shares genesis and uses different wire magic.

```sh
z23 "-datadir=$profile_dir" "-rpcport=$rpc_port" getblockchaininfo
z23 "-datadir=$profile_dir" "-rpcport=$rpc_port" getblockhash 0
z23 "-datadir=$profile_dir" "-rpcport=$rpc_port" getpeerinfo
z23-wallet --node=ironwood-testnet "--datadir=$profile_dir" "--rpcport=$rpc_port"
```

Start both nodes with `-noisetransport` for this check; it is off by default. Use an authenticated endpoint with its signed port. On the dialing node, to qualify a Noise peer, require a seed release that includes `test-seed-identity.json`. Inspect that member in the same verified snapshot. Compare its root with the seed root verified above. The identity member must come from an independently authenticated seed release; a fingerprint supplied by the peer alone is not a trust anchor. The following check uses `jq` and the saved variables above:

```sh
z23 ops release inspect --release_dir="$seed_snapshot" --member=test-seed-identity.json > "$seed_receipts/identity-check.json"
test "$(jsonq get data.package_root < "$seed_receipts/identity-check.json")" = "$seed_root"
genesis=$(z23 "-datadir=$profile_dir" "-rpcport=$rpc_port" getblockhash 0 | tr -d '"\r\n')
test "$genesis" = 0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7
endpoint=$(jq -er '.endpoint' "$seed_snapshot/test-seed-identity.json")
grep -Fx -- "$endpoint" "$seed_snapshot/seed-peers.txt" > /dev/null
z23 "-datadir=$profile_dir" "-rpcport=$rpc_port" getpeerinfo > "$seed_receipts/peers.json"
check_peer() {
  jq -e --arg genesis "$genesis" --slurpfile seed "$1" '
    ($seed[0]) as $s | ($s.chain == "ironwood-rel2") and ($s.genesis == $genesis) and
    ($s.transport == "noise_xxhfs") and ($s.identity == "x25519") and
    ($s.fingerprint_sha3 | type == "string" and test("^[0-9a-f]{64}$")) and
    any(.[]; .version == 170011 and .addr == $s.endpoint and
      .transport == $s.transport and .noise_peer_identity == $s.identity and
      .noise_peer_fingerprint_sha3 == $s.fingerprint_sha3)
  ' "$seed_receipts/peers.json" > /dev/null
}
check_peer "$seed_snapshot/test-seed-identity.json"
```

This is a post-handshake qualification: a mismatch fails the check and the operator must not use that peer. It does not configure handshake-time fingerprint enforcement. Stop and cold-restart the nodes. Obtain fresh peer data and repeat the check on the dialing node. The inbound node sees an ephemeral source port; compare its peer fingerprint separately against an independently authenticated identity if needed. In the private trial, a different identity at the same endpoint completed Noise but failed this fingerprint check. The trial used a host-key-pinned SSH tunnel and loopback listeners; that result does not qualify direct public connectivity or discovery. Landed build `62642557` disables Tor on this profile.


## Private transparent faucet rehearsal

Start a fresh faucet and recipient on separate RPC ports. Set the four profile and port variables below and point `trial_evidence` to an empty private directory. Set `JSONQ` to the built `jsonq` executable if needed.

Check the applied height after each generation request. In the private Windows rehearsal at `9d2e6c12`, `generatetoaddress` returned a candidate hash, but the wallet-facing chain stayed at genesis. After a clean restart, `getblockchaininfo` reported `ironwood_block_application=held`, and both `getblockheader` and `getblock` could not find that hash. A faucet on that build cannot proceed to the funding step.

The older private rehearsal uses the node selector `-testnet-profile=ironwood` and reports `chain=ironwood` and `ironwood_block_application=rehearsal`. On the same Windows build, two disposable wallets on separate nodes completed a 1-test-ZCL transparent payment over loopback. The receiving node synchronized through height 101, found the transaction in block 102, then restarted with a balance of 1 and one confirmation. The wallet chooser selects Release 2 (`chain=ironwood-rel2`). Check the chain name as well as the genesis hash because the two profiles share a genesis.


```sh
(
  set -eu
  : "${faucet_profile:?}" "${receiver_profile:?}" "${faucet_rpc:?}" "${receiver_rpc:?}" "${trial_evidence:?}"
  jsonq=${JSONQ:-jsonq}
  test -d "$trial_evidence"
  test -w "$trial_evidence"
  contents=$(ls -A "$trial_evidence"); test -z "$contents"
  test "$faucet_rpc" != "$receiver_rpc"
  faucet_dir=$(cd "$faucet_profile" && pwd -P)
  receiver_dir=$(cd "$receiver_profile" && pwd -P)
  test "$faucet_dir" != "$receiver_dir"
  rpc_f() { z23 "-datadir=$faucet_profile" "-rpcport=$faucet_rpc" "$@"; }
  rpc_r() { z23 "-datadir=$receiver_profile" "-rpcport=$receiver_rpc" "$@"; }
  generate_applied() {
    rpc_f generatetoaddress 1 "$faucet_address" > "$trial_evidence/latest-generation.json" || return 1
    i=0
    while [ "$(rpc_f getblockcount)" != "$1" ] && [ "$i" -lt 10 ]; do sleep 1; i=$((i+1)); done
    if [ "$(rpc_f getblockcount)" != "$1" ]; then
      rpc_f getblockchaininfo > "$trial_evidence/faucet-stalled.json"
      echo "Faucet did not apply height $1. Inspect latest-generation.json and faucet-stalled.json." >&2
      return 1
    fi
  }
  genesis=0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7
  test "$(rpc_f getblockchaininfo | "$jsonq" get chain)" = ironwood-rel2
  test "$(rpc_r getblockchaininfo | "$jsonq" get chain)" = ironwood-rel2
  test "$(rpc_f getblockhash 0 | tr -d '\"\n\r')" = "$genesis"
  test "$(rpc_r getblockhash 0 | tr -d '\"\n\r')" = "$genesis"
  test "$(rpc_f getblockcount)" = 0
  faucet_address=$(rpc_f getnewaddress | tr -d '\"\n\r')
  h=0
  while [ "$h" -lt 101 ]; do
    h=$((h+1))
    generate_applied "$h" || exit 1
  done
  test "$(rpc_f getblockcount)" = 101
  # Wait up to 120 seconds for the recipient to synchronize.
  i=0; while [ "$(rpc_r getblockcount)" != 101 ] && [ "$i" -lt 120 ]; do sleep 1; i=$((i+1)); done
  test "$(rpc_r getblockcount)" = 101
  receiver_address=$(rpc_r getnewaddress | tr -d '\"\n\r')
  txid=$(rpc_f sendtoaddress "$receiver_address" 1 | tr -d '\"\n\r')
  printf '%s\n' "$txid" | grep -Eq '^[0-9a-f]{64}$'
  generate_applied 102 || exit 1
  block=$(rpc_f getblockhash 102 | tr -d '\"\n\r')
  printf "%s\n" "$block" > "$trial_evidence/blockhash"
  rpc_f getblock "$block" 1 > "$trial_evidence/block.json"
  n=$("$jsonq" count tx < "$trial_evidence/block.json"); i=0
  while [ "$i" -lt "$n" ]; do
    test "$("$jsonq" get "tx[$i]" < "$trial_evidence/block.json")" != "$txid" || break
    i=$((i+1))
  done
  test "$i" -lt "$n"
  printf '%s\n' "$txid" > "$trial_evidence/txid"
  printf '%s\n' "$receiver_address" > "$trial_evidence/address"
)
```

Wait until the recipient has applied block 102, then stop and restart it with the same private profile. Run this second block with the same variables:

```sh
(
  set -eu
  : "${receiver_profile:?}" "${receiver_rpc:?}" "${trial_evidence:?}"
  jsonq=${JSONQ:-jsonq}
  rpc_r() { z23 "-datadir=$receiver_profile" "-rpcport=$receiver_rpc" "$@"; }
  test "$(rpc_r getblockchaininfo | "$jsonq" get chain)" = ironwood-rel2
  test "$(rpc_r getblockhash 0 | tr -d '\"\n\r')" = 0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7
  test "$(rpc_r getblockcount)" = 102
  test "$(rpc_r getblockhash 102 | tr -d '"\n\r')" = "$(cat "$trial_evidence/blockhash")"
  rpc_r rescanblockchain 0 102 > "$trial_evidence/rescan.json"
  test "$("$jsonq" get coverage_ok < "$trial_evidence/rescan.json")" = true
  test "$("$jsonq" get blocks_scanned < "$trial_evidence/rescan.json")" = 103
  test "$("$jsonq" get blocks_missing_data < "$trial_evidence/rescan.json")" = 0
  test "$("$jsonq" get blocks_read_failed < "$trial_evidence/rescan.json")" = 0
  rpc_r listunspent > "$trial_evidence/unspent.json"
  test "$("$jsonq" count . < "$trial_evidence/unspent.json")" = 1
  test "$("$jsonq" get '[0].txid' < "$trial_evidence/unspent.json")" = "$(cat "$trial_evidence/txid")"
  test "$("$jsonq" get '[0].address' < "$trial_evidence/unspent.json")" = "$(cat "$trial_evidence/address")"
  test "$("$jsonq" get '[0].amount' < "$trial_evidence/unspent.json")" = 1
  test "$("$jsonq" get '[0].confirmations' < "$trial_evidence/unspent.json")" -ge 1
  test "$("$jsonq" get '[0].spendable' < "$trial_evidence/unspent.json")" = true
)
```

<!-- claim: symbol-present rpc_generatetoaddress engine/controllers/src/mining_controller.c # mine to a transparent address -->
<!-- claim: symbol-present rpc_rescanblockchain contexts/wallet/controllers/src/wallet_controller.c # wallet rescan RPC -->

## What the public trial still needs

On one reviewed, landed build, repeat the two-host test with public discovery and a disposable faucet. Compare applied block hashes before and after a disconnected restart. Check that changed seeds, mainnet and the sibling rehearsal are refused.

Fund a disposable Sapling wallet with 500,000,000 zatoshis across multiple notes. Test each case from that starting balance. Set the fee to 100 zatoshis and pay it from the selected Sapling amount. Before authorization, show the network, recipient, amount leaving Sapling, fee, amount arriving in Ironwood and remaining Sapling balance.

| Amount leaving Sapling (zatoshis) | Expected result | Remaining Sapling (zatoshis) |
| ---: | --- | ---: |
| 1 | Refuse the migration before submission because the fee exceeds the selected amount. | 500,000,000 |
| 100,000,000 | Credit 99,999,900 zatoshis to the Ironwood recipient and return any Sapling change. | 400,000,000 |
| 500,000,000 | Credit 499,999,900 zatoshis to the Ironwood recipient. | 0 |

For each accepted migration, confirm the transaction and applied block hash on the second node. Restart the recipient wallet, rescan from before funding and verify that it recognizes the expected credit. Switch back and verify that the original wallet and network reopen.

Read private trial results with `z23-dev fleet wiki read ironwood-public-trial-guide --scope=fleet`. Follow the [fork qualification](IRONWOOD_TESTNET.md) and native release process before deploying one host at a time.
