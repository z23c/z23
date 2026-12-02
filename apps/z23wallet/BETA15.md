<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Windows wallet parity with ZclWallet beta15

Use the Windows beta15 wallet and its matching zclassicd as the reference. The pinned source is [v2.1.2-beta15 at c003d1a](https://github.com/ZClassicCommunity/zclassic/tree/c003d1a77c0b42294e817dc436813f5880a190a4/wallet/src). The main window installs pages, menus and conditional tools at runtime. Include those actions alongside the forms in `mainwindow.ui`.

The table records the scope checked through Z23 revision `f707f419f0`. An open check needs a comparison using disposable wallets. A fixture result covers only the behavior named.

| Beta15 workflow | C23 evidence and remaining Windows checks |
| --- | --- |
| Home and connection | A local beta15 node supplied a real balance through authenticated loopback RPC. Switching between zclassicd and a private Ironwood node restored the selected endpoint. Check a locked wallet, rescanning, disconnect and reconnect, and large-font scrolling. |
| Receive | For an existing unfunded Sapling address, the C23 clipboard and an independent QR decoder matched all 91 characters returned by beta15. Verify issuance on an empty wallet in a landed build. Compare transparent addresses, Previous and Next address selection, labels and payment requests. |
| Send | A disposable transparent-to-Sapling payment from the C23 Send view and worker reached beta15 regtest block 102. The recipient amount and fee matched the review. Check each source pool, change, fees, multiple recipients, memos, failed or interrupted sends, and recovery after restart. |
| Address book, payment URI and recurring payments | The C23 address-book menu opens from Send. Compare the full address-book page, file import, edits, removal and persistence after restart. Exercise URI input and recurring schedules through review, cancellation and duplicate prevention. |
| Activity and export | C23 has a transaction table, memo view, reply and transaction details. Compare confirmed, pending, expired and reorged rows against the same node. Verify transaction-file export, contents, ordering and cancellation. |
| Wallet backup, restore, key actions and Sapling turnstile | Compare the phrase-coverage report, phrase verification and restore, wallet-file backup, import and export menus, and migration progress with an isolated wallet. Require recovery after restart and the same ownership afterwards. Use disposable fixture material for every key operation. |
| Settings, node and desktop | Compare the external and embedded daemon modes separately. Cover the hashrate chart, recent blocks and lookup, diagnostics, startup and shutdown, settings save and undo, repair, refresh, update check, About and tray actions. Include first launch and a second launch with saved settings. |
| Tokens and Names | Beta15 installs these views conditionally. Check each with its index available and unavailable, including the user actions enabled by the indexed daemon. |

Start a comparison with the [wallet build and test commands](README.md). Record the two binary versions, network, initial wallet state, user action, RPC result and visible outcome. For a payment, compare the reviewed amount and fee with the receiving wallet and confirmed transaction. For a wallet change, reopen the same disposable wallet and verify the resulting state.

## Ironwood fork testnet

Track the fork separately from the beta15 comparison. On Windows, two disposable Release2 nodes completed a loopback handshake against the same private genesis. A peer subsequently reported one header and zero applied blocks. On that build the selected Release2 profile holds block application. A header or a candidate hash alone cannot establish a faucet balance or a confirmed payment.

The public trial still needs an identified fork parent and inherited state, two-way replay rejection, public peer discovery, a confirmed faucet payment, and a fee-paying Sapling-to-Ironwood migration recovered by the recipient after restart. Keep the testnet identity visible through network selection, receiving, review and confirmation. Use the [Ironwood qualification record](../../docs/work/IRONWOOD_TESTNET.md) and [public trial procedure](../../docs/work/IRONWOOD_PUBLIC_TRIAL.md) for the exact requirements.
