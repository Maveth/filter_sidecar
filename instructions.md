# Sift

Marks transactions in the mempool of Bitcoin Knots on a StartOS 0.4 server, then leaves them out of the block. The existing Sift page is the screen for those rules. This package does not change Knots settings and it does not restart Knots.

Install and start your Knots node, then install Sift and complete its Connection task.

## Connection

Open **Sift**, then **Connection**.

Choose the installed Knots service that owns the mempool. The Bitcoin service includes compatible registry flavors such as Kilombino's Knots. Paul's XBT and SHA256 companions appear separately. Leave the host override blank to discover the RPC endpoint. Dry run reads the mempool and logs matches without applying priorities or submitting packages.

For a standalone Plumb node, select **External Plumb / Knots node (RPC)** and enter the host, RPC port, username and password that node uses. Select HTTPS if the endpoint serves TLS. Use a private connection for HTTP. This option works without installing Plumb as a StartOS service. A Plumb Linux release archive installs on its own host.

Reopen **Connection** to switch nodes later. Sift reconnects with the selected node's cookie and retains your rules. Earlier priority changes belong to the previous node. Peer exchange requires protocol 2 and the same chain fingerprint. Older peers must upgrade to exchange data.

## Rules

Open the **Sift** interface. That is the same page used outside StartOS: each shape has a switch, and saving writes the rules file on this service. It does not write `bitcoin.conf`.

The switches start from the packaged example. Turn on only the rows you want.

## Peers

The hello port is for another Sift. The address on the **Interfaces** page is the one to publish. A loopback address cannot be dialed by anyone else.

## Umbrel

This is the same program. Umbrel uses the Bitcoin provider selected on that platform. Umbrel builds the image on the device from this folder. The StartOS package is a different install.

Umbrel only installs from an app store, and it replaces the official store from git, so a folder dropped there is removed on the next store update. Make a separate store:

1. Install Bitcoin Knots or Bitcoin Plumb and leave it running. Plumb is available from [Leo's Misc store](https://github.com/Horizon-btc/Bitcoin-store/tree/master/btc-plumb).
2. On the Umbrel, create a store and put this whole folder inside it under the name `sift`. Leave out `node_modules`. The folder name matches `id: sift` in `umbrel-app.yml`.
3. Next to that folder, not inside it, write `umbrel-app-store.yml` with `id: sift` and `name: Sift`.
4. That store has to be a git repository. In the Umbrel App Store menu, choose Community App Stores and add the repository URL.
5. Open that store, install Sift, and choose your running Knots or Plumb app when Umbrel asks which Bitcoin app to use.

The first start pulls `python:3.11-slim` and builds the image. Umbrel supplies the selected node's RPC address, username, and password. Plumb exports port 10332. The rules page opens from the Sift icon. Switches start from the example and stay off until you turn them on. Saving writes this app's rules file. It does not write `bitcoin.conf`.

Other Sift nodes dial port 8337. In the app environment, set `SIFT_ANNOUNCE` to this Umbrel's reachable address and that port, such as `192.168.1.20:8337`. Leave `SIFT_DRY_RUN` empty. Set it to `true` only when the marker should log and not mark. Restart the app after either change. The address is on the Umbrel Settings page. A listen address of `0.0.0.0` stays local, so other nodes will not dial it.

The page reads the marker log from the app data file `sidecar.log`. A later program change is a new image build. The update button in Umbrel follows the `version` line in `umbrel-app.yml`.
