# Sift

A spam filter and whitelist sidecar for a Bitcoin node. The repository name stays `filter_sidecar`. The limits that do not change are in [SPEC.md](SPEC.md).

Sift watches one node's mempool. A transaction that matches a spam check gets `prioritisetransaction` with a negative fee larger than a block of fees, so the node leaves it out of the block. Children of a marked transaction are marked too. The mark does not stop relay. Knots builds the only template. The gateway does not connect to this program.

One node holds one policy. A second cut of the same mempool is the template filter, not a second sidecar on this node.

## What a startup reads

A startup reads local files. It does not call GitHub.

`rules.json` is the on/off switch and the numbers. The marker re-reads it every poll. This file is not downloaded. A remote copy of it could mark ordinary payments.

`shapes.json` is the catalog. Spam rows are `SFS-1` and up, whitelist rows are `WLS-1` and up, and watch rows are `WCH-1` and up. The number is the id. The old name is the slug. `shapes/` holds the same catalog as one file per shape, which is what the download button fetches.

A shape is JSON. Its `checker` field names a function already compiled into `spamcore.py`. The numbers live in the rules file. A checker name this copy does not have is stored and does not run. A new way to look at a transaction is still a change to `spamcore.py`, then a shape file that names it.

A fresh copy of this repo already contains the catalog, so the first start does not need the network.

## Download

The gear on the page has Download shapes. It fetches ids that are missing from `https://raw.githubusercontent.com/Maveth/filter_sidecar/main/shapes`. Public additions are stored in `shapes.downloaded.json` and private imports in `shapes.local.json` on the Sift data volume. The page reads them immediately. Restart Sift to load them into the marker. Private definitions are excluded from peer offers. It does not replace `rules.json`. A new shape stays off until it is turned on, and it still does nothing unless this copy has that checker.

## Run

```
cp config.json.example config.json
cp rules.json.example rules.json
python3 sidecar.py config.json
```

Put the node login only in `config.json`. That file is not committed. `config.json.example` leaves the user and the password empty and points at `127.0.0.1`. Use a cookie file or fill in the user and password locally. `dry_run` is off unless that file sets it true. With it on, the log names the transactions and the node is not changed. A node restart forgets the marks. The next poll walks the mempool again.

## Node filter

The settings checkbox NODE FILTER (FlyTheElephant) is the light form of [FlyTheElephant's bitcoin-peer-manager](https://github.com/FlyTheElephant1/bitcoin-peer-manager). There is no peer database. On the sidecar's existing peer check, a peer that advertises `BLAKE2B` stays. Up to two inbound peers whose user agent is `/Satoshi:32.1.0/` or newer stay, so a SHA256 Core peer can still relay across chains. A manual addnode peer stays. The rest are disconnected with `disconnectnode`. They are not banned. The checkbox is on until this box turns it off.

## Check one transaction

`POST /api/explain` takes `{"txid":"..."}` or `{"raw":"<hex>"}` and returns the trace for the rules on this node. The call does not mark the transaction.

The trace has `shapes`, `whitelists`, `spam_reason`, `decision`, `decided_by`, and `decision_why`. Each shape includes `why`, such as the output count and sat line. A spam shape and a whitelist pass can both be present. A txid that is still in the mempool also returns `fee_sat`, `weight`, and the descendant package from base fees. When the transaction itself is clean and a mempool ancestor would be marked, `child_of` names that ancestor and the decision is `child of` that reason. `sigops` is empty when the node does not put that count on the mempool entry.

`trial` is optional and is not written: `{"rules": {"rejectparasites": false}, "sat_vb": 3}`. It can name a dust line or a Knots switch the settings page will not save.

The main page and the settings page show the curl with the address the page was opened on. Replace `TXID`. The settings copy stays if the main page later shows the mempool.

## Samples

`shapes/SFS-29.sample.json` sits beside `shapes/SFS-29.json`. It is an example from this program's own tests: `id`, `raw`, `rules`, and `expect`. `fee`, `weight`, `sigops`, and `sat_vb` are included when that check needs them. The download skips any id containing `.sample`. The marker does not load these files, and they are not offered to peers. The unit test reads each sample and checks the explain result.

## Page

```
python3 ui.py rules.json
```

Opens `http://127.0.0.1:8093/`. The arguments after the rules file are the port, the log file, and an optional bind address. The page lists the catalog, the peers, and the gear for settings, the log, and the inbox. It does not write `bitcoin.conf` and it does not restart the node.

Show current bitcoin.conf reads that node's own file. It is the `bitcoin.conf` next to the RPC cookie, or `bitcoin_conf` in `config.json` when Umbrel mounts the node data at `/bitcoin`. Only the policy lines in the file are shown. An RPC password is not shown. A line the file does not set is not filled in from a Knots default. `node-paths.json` is only a fallback when the conf is not beside the cookie.

## Peers

A sidecar listens on its own port. The usual search looks at each Bitcoin peer on that peer's port plus 4, which is 8337 when the peer is on 8333, once an hour per peer. The gear can set a different number. The hello carries ids, the git commit, and the announced addresses. It does not carry the shape files or the transactions. A peer asks for an id it does not have. A whitelist package id is the hash of one set. WLS-1 is one Ark parent and its child. WLS-2 is one low-fee transaction and the descendants that pay for it. A different pair is a different hash. The receiver computes that hash and drops the package when it does not match. The receiver computes that hash and drops the package when it does not match. A package is not sent again to a peer that already has it. The Packages card counts verified packages received, then packages sent. One hash counts once. A signed package is not asked for unless accept packages is on. A received shape stays off. A received package is inserted one transaction after another. WLS-1 uses the Ark bypass on the parent only: sendrawtransaction with ignore_rejects for the min-relay and anchor-dust reasons, then the child as a normal transaction. WLS-2 uses ignore_rejects for min-relay on every transaction except the last. A conflict is logged and not retried. submitpackage is not used. The spam mark is not applied to an Ark parent or its descendants.

## Not in this repository

No RPC password, no cookie, no peer address, and no path on this machine. `config.json`, the peer files, the inbox, and `node-paths.json` stay on the machine that runs Sift.
