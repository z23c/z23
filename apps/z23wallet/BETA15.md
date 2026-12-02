<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Windows wallet parity with ZclWallet beta15

Use the Windows beta15 wallet and its matching zclassicd as the reference. The pinned source is [v2.1.2-beta15 at c003d1a](https://github.com/ZClassicCommunity/zclassic/tree/c003d1a77c0b42294e817dc436813f5880a190a4/wallet/src). The main window installs pages, menus and conditional tools at runtime. Include those actions alongside the forms in `mainwindow.ui`.

Windows results below name the Z23 revision tested. Development revisions have their own checks and may still be awaiting release. Open checks need a comparison using disposable wallets.

| Beta15 workflow | C23 evidence and remaining Windows checks |
| --- | --- |
| Home and connection | A local beta15 node supplied a real balance through authenticated loopback RPC. Switching between zclassicd and a private Ironwood node restored the selected endpoint. On development revision `a8b214a7b1`, a hard disconnect hid the old Receive address. When a different beta15 wallet opened on the same port, the QR and clipboard matched the new wallet. During a beta15 rescan at regtest height 146, the Home view showed the startup card and withheld the available balance. The same process then displayed the private balance returned by the daemon. On revision `3da8473785`, the headless driver sampled production queries and rendering every 2 ms to observe the 62 ms scan. The installed Win32 wallet also caught a 979 ms rescan of 4,146 blocks with default polling. One launch showed “Rescanning” and “Balance unavailable”. A second launch during the same scan displayed the balance after 1,138 ms. Its 11.74895 test ZCL matched beta15. A locked wallet and large-font scrolling still need checks on this revision. |
| Receive | For an existing unfunded Sapling address, the C23 clipboard and an independent QR decoder matched all 91 characters returned by beta15. Verify issuance on an empty wallet in a landed build. Compare transparent addresses, Previous and Next address selection, labels and payment requests. |
| Send | On published revision `9d2d3e53e5`, the C23 Send view and worker confirmed all four transparent and Sapling routes on isolated beta15 regtest. See the payment checks below. Compare fee changes, failure handling and wallet behavior during a reorg. |
| Address book, payment URI and recurring payments | The C23 address-book menu opens from Send. Compare the full address-book page, file import, edits, removal and persistence after restart. Exercise URI input and recurring schedules through review, cancellation and duplicate prevention. |
| Activity and export | C23 has a transaction table, memo view, reply and transaction details. See the [Activity and CSV export checks](#activity-and-csv-export) for the confirmed, pending, reorged and expired regtest observations. |
| Wallet backup, restore, key actions and Sapling turnstile | Compare the phrase-coverage report, phrase verification and restore, wallet-file backup, import and export menus, and migration progress with an isolated wallet. Require recovery after restart and the same ownership afterwards. Use disposable fixture material for every key operation. |
| Settings, node and desktop | Compare the external and embedded daemon modes separately. Cover the hashrate chart, recent blocks and lookup, diagnostics, startup and shutdown, settings save and undo, repair, refresh, update check, About and tray actions. Include first launch and a second launch with saved settings. |
| Tokens and Names | Beta15 installs these views conditionally. Check each with its index available and unavailable, including the user actions enabled by the indexed daemon. |

Start a comparison with the [wallet build and test commands](README.md). Record the two binary versions, network, initial wallet state, user action, RPC result and visible outcome. For a payment, compare the reviewed amount and fee with the receiving wallet and confirmed transaction. For a wallet change, reopen the same disposable wallet and verify the resulting state.

## Confirmed regtest payments

On Windows, the C23 Send controls and worker at `9d2d3e53e5` submitted each payment to the beta15 daemon with zero peers. The daemon mined one block per payment. Each transaction paid a 0.0001 test ZCL fee.

| Source | Destination | Confirmed amount (test ZCL) | Additional check |
| --- | --- | ---: | --- |
| Sapling | Transparent | 1.25 | Declining the disclosure warning and reviewing again produced one payment. |
| Sapling | Sapling | 0.75 | The recipient recovered the exact UTF-8 memo and padding. |
| Transparent | Transparent | 0.5 | The recipient received the reviewed amount. |
| Transparent | Sapling | 0.4999 | Max used the 0.5 source balance and left zero after the fee. |

A separate transaction paid two Sapling recipients 0.12 and 0.23 test ZCL. Both received the same transaction ID and their own byte-for-byte matching memo. The source balance fell from 0.4999 to 0.1498, including one fee.

For interrupted sends, the driver closed the GUI after beta15 returned an operation ID. With the daemon still running, a fresh GUI process reopened the saved operation and **Check again** returned the original transaction ID. The mempool contained exactly that transaction before and after the check. In a second trial, the daemon confirmed the payment and restarted before the GUI reopened. Its operation queue was empty. **Check again** still returned the original confirmed transaction ID and the mempool stayed empty.

## Activity and CSV export

On published revision `3da8473785`, one open Activity view followed a 0.01 test ZCL receipt through a one-block regtest reorg and back to the original tip. The same recipient row showed the amount and memo throughout. Its confirmed, pending and reconfirmed styles matched the daemon confirmation counts of one, zero and one.

At height 111, beta15 and the same C23 revision showed a pending Sent row and a pending Received row for a 0.01 test ZCL transparent self-payment. A second isolated regtest chain omitted the transaction past its expiry height of 132. At height 146, the mempool no longer contained it. Beta15 reported it as expired with −1 confirmations and retained the sent row. Activity displayed one dimmed **Expired** row with zero confirmations.

On development revision `b020e162c2`, native Save As exported 550 synthetic payments to a Unicode filename. Cancelling made zero history reads. On the same revision, a separate export from a zero-peer beta15 regtest wallet at block 110 matched all 123 rows independently reconstructed from daemon RPC. The comparison covered 115 legacy history rows and eight non-change Sapling receipts across eight owned addresses. Type, address, amount including fees, local date and time, and memo matched for every row, including six nonempty memos.

## Ironwood fork testnet

Track the fork separately from the beta15 comparison. On Windows, two disposable Release2 nodes completed a loopback handshake against the same private genesis. A peer subsequently reported one header and zero applied blocks. On that build the selected Release2 profile holds block application. A header or a candidate hash alone cannot establish a faucet balance or a confirmed payment.

The public trial still needs an identified fork parent and inherited state, two-way replay rejection, public peer discovery, a confirmed faucet payment, and a fee-paying Sapling-to-Ironwood migration recovered by the recipient after restart. Keep the testnet identity visible through network selection, receiving, review and confirmation. Use the [Ironwood qualification record](../../docs/work/IRONWOOD_TESTNET.md) and [public trial procedure](../../docs/work/IRONWOOD_PUBLIC_TRIAL.md) for the exact requirements.
