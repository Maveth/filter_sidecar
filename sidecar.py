#!/usr/bin/env python3
"""Mark spam in one node's mempool and leave the mark there.

The gateway never connects to this program. Knots builds the only template.
One node, one policy. dry_run is off unless the config sets it true.
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import shape_catalog
import board
from hello import Directory, outbound_sidecar_addrs, port_offset, probe_is_due
from settings import migrate_rules_file
from datetime import datetime, timezone
import builtins

def _stamp(*args, **kwargs):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    builtins.print(now, *args, **kwargs)

print = _stamp

_SATOSHI_VERSION = re.compile(r"/Satoshi:(\d+)\.(\d+)\.(\d+)")
_CORE_KEEP = (32, 1, 0)
_CORE_KEEP_COUNT = 2
_NODE_FILTER_SECONDS = 15


def _service_text(peer: dict) -> str:
    names = peer.get("servicesnames") or []
    if isinstance(names, list):
        return ",".join(str(name) for name in names).upper()
    return str(names).upper()


def _satoshi_version(subver: str) -> tuple[int, int, int] | None:
    match = _SATOSHI_VERSION.search(subver or "")
    if match is None:
        return None
    return tuple(int(part) for part in match.groups())


def chain_uses_blake2b(info: dict) -> bool:
    """True when this node's getblockchaininfo carries difficulty_blake2b.

    A SHA-256 node does not have that field. Main and test both use the same check.
    """
    return "difficulty_blake2b" in info


def node_filter_drops(peers: list[dict], keep: int = _CORE_KEEP_COUNT, *, blake: bool = True) -> list[dict]:
    """Peers to disconnect. The direction follows the chain. It does not ban.

    On a BLAKE2b node, peers without the BLAKE2B bit are dropped. Up to `keep`
    oldest inbound Core 32.1.0+ stay. On a SHA-256 node those peers stay, and
    only `keep` BLAKE2B peers are accepted. Manual peers stay either way.
    """
    if not blake:
        ranked = [
            peer for peer in peers
            if peer.get("connection_type") != "manual" and "BLAKE2B" in _service_text(peer)
        ]
        ranked.sort(key=lambda peer: (peer.get("conntime") or 0, peer.get("id") or 0))
        spared = {peer.get("id") for peer in ranked[: max(0, keep)] if isinstance(peer.get("id"), int)}
        return [
            peer for peer in peers
            if isinstance(peer.get("id"), int)
            and peer.get("connection_type") != "manual"
            and "BLAKE2B" in _service_text(peer)
            and peer.get("id") not in spared
        ]
    ranked = []
    for peer in peers:
        if "BLAKE2B" in _service_text(peer) or peer.get("connection_type") == "manual":
            continue
        version = _satoshi_version(str(peer.get("subver") or ""))
        if peer.get("inbound") and version is not None and version >= _CORE_KEEP:
            ranked.append(peer)
    ranked.sort(key=lambda peer: (peer.get("conntime") or 0, peer.get("id") or 0))
    spared = {peer.get("id") for peer in ranked[: max(0, keep)] if isinstance(peer.get("id"), int)}
    drops = []
    for peer in peers:
        if "BLAKE2B" in _service_text(peer) or peer.get("connection_type") == "manual":
            continue
        if peer.get("id") in spared:
            continue
        if isinstance(peer.get("id"), int):
            drops.append(peer)
    return drops


def apply_node_filter(node: Node, peers: list[dict]) -> int:
    try:
        info = node.call("getblockchaininfo", [])
    except Exception as exc:
        print(f"node filter skipped: {exc}", flush=True)
        return 0
    if not isinstance(info, dict):
        print("node filter skipped: chain unknown", flush=True)
        return 0
    dropped = 0
    for peer in node_filter_drops(peers, blake=chain_uses_blake2b(info)):
        peer_id = peer["id"]
        try:
            node.call("disconnectnode", ["", peer_id])
        except Exception as exc:
            print(f"node filter drop failed id={peer_id}: {exc}", flush=True)
            continue
        print(f"node filter drop id={peer_id} {peer.get('subver') or ''}", flush=True)
        dropped += 1
    return dropped


def load_sift_local(path: Path) -> dict:
    try:
        loaded = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        loaded = {}
    if not isinstance(loaded, dict):
        loaded = {}
    return loaded


def node_filter_pass(node: Node, local: dict) -> int:
    """One getpeerinfo and disconnect pass. Off, or an empty peer list, drops nothing."""
    if local.get("node_filter", True) is not True:
        return 0
    try:
        peers = node.call("getpeerinfo", []) or []
    except Exception as exc:
        print(f"node filter peer list failed: {exc}", flush=True)
        return 0
    if not isinstance(peers, list) or not peers:
        return 0
    return apply_node_filter(node, peers)


def node_filter_loop(node: Node, local_path: Path) -> None:
    """Run NODE FILTER on its own. It does not open the peer-directory port."""
    while True:
        try:
            node_filter_pass(node, load_sift_local(local_path))
        except Exception as exc:
            print(f"node filter pass failed: {exc}", flush=True)
        time.sleep(_NODE_FILTER_SECONDS)

from spamcore import ANCHOR_SCRIPT, package_from_entry, package_paid_clean, prevout_scripts, single_opreturn, tx_input_outpoints, tx_is_ark_whitelist, wants_prevouts, whitelist_items, tx_reject_reason, _tx_parts

# Larger than a block of fees, so a child cannot pay a marked parent back in.
# Satoshis. Knots adds this to the fee it uses for mining selection only.
DEFAULT_DELTA = -1_000_000_000_000_000
# Put back on a whitelist transaction and its descendants. 1000 covers the
# 240 sat dust-anchor penalty and leaves the pair above 1 sat/vB.
WHITELIST_DELTA = 1000
HERE = Path(__file__).resolve().parent


def peer_paths(cfg: dict, cfg_path: Path) -> tuple[Path, Path, Path, Path]:
    """Peer list, status, inbox, and manual files.

    The page reads sidecar.peers.json and sidecar.status.json beside the log.
    A config that says peers.json must not reuse that one file for status.
    """
    raw = str(cfg.get("peers_file") or "").strip()
    peers = Path(raw) if raw else cfg_path.parent / "sidecar.peers.json"
    if not peers.is_absolute():
        peers = cfg_path.parent / peers
    if not peers.name.endswith(".peers.json"):
        peers = peers.with_name("sidecar.peers.json")
    status = peers.with_name(peers.name.replace(".peers.json", ".status.json"))
    inbox = peers.with_name(peers.name.replace(".peers.json", ".inbox.json"))
    manual = peers.with_name(peers.name.replace(".peers.json", ".manual.json"))
    return peers, status, inbox, manual


def _mirror_startos_log() -> None:
    """StartOS reads /data/sidecar.log. The service log is a different stream."""
    state = os.environ.get("SIFT_DIR", "").strip()
    if not state:
        return
    path = Path(state) / "sidecar.log"
    stream = sys.stdout

    class _Tee:
        def write(self, data):
            stream.write(data)
            stream.flush()
            try:
                with path.open("a", encoding="utf-8") as handle:
                    handle.write(data)
            except OSError:
                pass
            return len(data) if isinstance(data, str) else 0

        def flush(self):
            stream.flush()

    sys.stdout = _Tee()


def load_json(path: Path) -> dict:
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a JSON object")
    return data


def _basic(user: str, password: str) -> str:
    import base64
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class Node:
    def __init__(self, cfg: dict) -> None:
        self.url = str(cfg.get("rpc_url") or "").rstrip("/")
        self.cookie = str(cfg.get("cookie_file") or "")
        user = str(cfg.get("rpc_user") or "")
        password = str(cfg.get("rpc_password") or "")
        if self.cookie:
            pair = Path(self.cookie).read_text().strip()
            user, _, password = pair.partition(":")
        self._auth = None
        if user or password:
            self._auth = _basic(user, password)

    def _reload_cookie(self, attempted_auth: str | None) -> bool:
        """The node writes a new cookie each time it starts. True when it changed."""
        if not self.cookie:
            return False
        try:
            user, separator, password = Path(self.cookie).read_text().strip().partition(":")
        except (OSError, UnicodeError):
            return False
        if not separator or not user or not password:
            return False
        auth = _basic(user, password)
        if auth == attempted_auth:
            return False
        self._auth = auth
        return True

    def _open(self, body: bytes, timeout: int):
        """POST to the node. A 401 after a node restart gets one retry with the new cookie."""
        for retry in (False, True):
            req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
            attempted_auth = self._auth
            if attempted_auth:
                req.add_header("Authorization", attempted_auth)
            try:
                return urllib.request.urlopen(req, timeout=timeout)
            except urllib.error.HTTPError as exc:
                if retry or exc.code != 401 or not self._reload_cookie(attempted_auth):
                    raise
                exc.close()
                print("node cookie changed, read it again", flush=True)

    def call(self, method: str, params: list):
        if not self.url:
            raise RuntimeError("rpc_url is empty")
        body = json.dumps({"jsonrpc": "1.0", "id": "sidecar", "method": method, "params": params}).encode()
        try:
            with self._open(body, 60) as resp:
                payload = json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode(errors="replace")
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError as err:
                raise RuntimeError(f"{method}: HTTP {exc.code} {exc.reason} {raw}".rstrip()) from err
        if payload.get("error"):
            raise RuntimeError(f"{method}: {payload['error']}")
        return payload.get("result")

    def batch(self, calls: list[tuple[str, list]], timeout: int = 120) -> list:
        """One HTTP request, many RPC calls. A failed call comes back as None."""
        if not self.url:
            raise RuntimeError("rpc_url is empty")
        body = json.dumps([
            {"jsonrpc": "1.0", "id": i, "method": method, "params": params}
            for i, (method, params) in enumerate(calls)
        ]).encode()
        with self._open(body, timeout) as resp:
            payload = json.loads(resp.read().decode())
        if isinstance(payload, dict):
            if payload.get("error"):
                raise RuntimeError(str(payload["error"]))
            payload = [payload]
        by_id = {item.get("id"): item for item in payload if isinstance(item, dict)}
        out = []
        for i in range(len(calls)):
            item = by_id.get(i) or {}
            out.append(None if item.get("error") else item.get("result"))
        return out


def rules_stamp(path: Path) -> tuple[int, int]:
    st = path.stat()
    return st.st_mtime_ns, st.st_size


ARK_IGNORE = ["min relay fee not met", "dust-nonanchor", "dust-nonzero", "dust"]
FEE_IGNORE = ["min relay fee not met"]
ALREADY = ("already in mempool", "txn-already-in-mempool", "txn-already-known")


def _rpc_text(exc: Exception) -> str:
    return str(exc).lower()


def send_one(node: Node, raw_hex: str, ignores: list[str]) -> str:
    """Add one transaction. A conflict stops the caller. An already-present tx is fine."""
    try:
        node.call("sendrawtransaction", [raw_hex, 0, 0, ignores])
    except RuntimeError as exc:
        text = _rpc_text(exc)
        if any(phrase in text for phrase in ALREADY):
            return "already"
        if "conflict" in text:
            return "conflict"
        return "rejected"
    return "added"


def package_hexes(pkg: dict) -> list[str]:
    hexes = [str(pkg.get("parent") or "")]
    child = str(pkg.get("child") or "")
    if child:
        hexes.append(child)
    hexes.extend(str(part) for part in pkg.get("extra") or [])
    return [item for item in hexes if item]


def topo_order(node: Node, hexes: list[str]) -> list[str] | None:
    """Parents before the transactions that spend them. None if the set does not order."""
    decoded = []
    for raw_hex in hexes:
        try:
            info = node.call("decoderawtransaction", [raw_hex])
        except RuntimeError:
            return None
        if not isinstance(info, dict) or not info.get("txid"):
            return None
        prevs = [vin["txid"] for vin in info.get("vin") or [] if isinstance(vin, dict) and vin.get("txid")]
        decoded.append((raw_hex, info["txid"], prevs))
    ids = {txid for _raw, txid, _prevs in decoded}
    deps = {txid: {prev for prev in prevs if prev in ids} for _raw, txid, prevs in decoded}
    by_id = {txid: raw_hex for raw_hex, txid, _prevs in decoded}
    ordered_ids = []
    while len(ordered_ids) < len(decoded):
        ready = sorted(txid for txid, need in deps.items() if txid not in ordered_ids and not need)
        if not ready:
            return None
        txid = ready[0]
        ordered_ids.append(txid)
        for need in deps.values():
            need.discard(txid)
    return [by_id[txid] for txid in ordered_ids]


def submit_package(node: Node, pkg: dict) -> str:
    """Insert one received set, one transaction after another. No retry on conflict."""
    shape = str(pkg.get("shape") or "")
    ordered = topo_order(node, package_hexes(pkg))
    if not ordered:
        return "unordered"
    if shape == "WLS-1":
        ignores_for = [ARK_IGNORE] + [[] for _ in ordered[1:]]
    else:
        ignores_for = [FEE_IGNORE for _ in ordered[:-1]] + [[]]
    notes = []
    for raw_hex, ignores in zip(ordered, ignores_for):
        result = send_one(node, raw_hex, ignores)
        notes.append(result)
        if result in {"conflict", "rejected"}:
            return " ".join(notes) + " stopped"
    return " ".join(notes)


def submit_pending(node: Node, directory: Directory) -> None:
    while directory.pending_submit:
        digest = directory.pending_submit.pop(0)
        if digest in directory.submitted:
            continue
        pkg = directory.packages.get(digest)
        directory.submitted.add(digest)
        if not pkg:
            continue
        result = submit_package(node, pkg)
        print(f"submit {pkg.get('shape')} {digest[:12]} {result}", flush=True)


def mark(node: Node, txid: str, delta: int, reason: str, dry_run: bool) -> None:
    if dry_run:
        print(f"would mark {txid} {reason} delta={delta}", flush=True)
        return
    node.call("prioritisetransaction", [txid, 0, int(delta)])
    print(f"marked {txid} {reason} delta={delta}", flush=True)


def unmark(node: Node, txid: str, delta: int, dry_run: bool) -> None:
    """Knots adds each fee delta. The opposite delta removes a mark."""
    if dry_run:
        print(f"would unmark {txid} delta={-delta}", flush=True)
        return
    node.call("prioritisetransaction", [txid, 0, int(-delta)])
    print(f"unmarked {txid} delta={-delta}", flush=True)


def fee_delta_sat(entry: dict) -> int:
    fees = entry.get("fees") or {}
    base = fees.get("base")
    modified = fees.get("modified")
    if base is None or modified is None:
        return 0
    return int(round((float(modified) - float(base)) * 100_000_000))


def already_marked(entry: dict, delta: int) -> bool:
    return fee_delta_sat(entry) <= delta // 2


def priority_top_up(have: int, want: int) -> int:
    """Sats still to add so this node's priority delta reaches want. Knots adds each call."""
    if want <= 0 or have >= want:
        return 0
    return want - have


def whitelist_priority_add(have: int, want: int, spam_delta: int) -> int:
    """Sats to add so a whitelist ends at want.

    A spam mark is a large negative, and the same mark can have been added more
    than once. The whole of that negative is removed, then the priority lands on
    want. A transaction with no spam mark only needs the top-up. want of 0 clears
    a spam mark and adds nothing else. The node's small dust penalty is not this
    mark, and it is not part of the priority delta.
    """
    if want < 0:
        return 0
    if spam_delta < 0 and have <= spam_delta // 2:
        return -have + want
    return priority_top_up(have, want)


def _priority_add(node: Node, txid: str, add: int) -> str:
    """ok, or dust when Knots refuses priority on a dust output."""
    try:
        node.call("prioritisetransaction", [txid, 0, add])
    except Exception as exc:
        body = ""
        read = getattr(exc, "read", None)
        if read is not None:
            try:
                body = read().decode(errors="replace")
            except Exception:
                body = ""
        text = f"{exc} {body}".lower()
        if "dust" in text:
            return "dust"
        raise
    return "ok"


def bonus_path(cfg: dict, cfg_path: Path) -> Path:
    """Beside the peer list. That directory is /data on StartOS and Umbrel."""
    peers, _status, _inbox, _manual = peer_paths(cfg, cfg_path)
    return peers.with_name("sidecar.boosted.json")


def load_bonuses(path: Path) -> dict[str, int]:
    try:
        loaded = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    rows = loaded.get("bonuses") if isinstance(loaded, dict) else None
    if not isinstance(rows, dict):
        return {}
    out: dict[str, int] = {}
    for txid, amount in rows.items():
        if isinstance(txid, str) and isinstance(amount, int) and not isinstance(amount, bool) and amount > 0:
            out[txid] = amount
    return out


def save_bonuses(path: Path, bonuses: dict[str, int]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    blob = json.dumps({"version": 1, "bonuses": bonuses}, indent=2) + "\n"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(blob)
    tmp.replace(path)


def unboost(node: Node, txids: list[str], boosted: set[str], bonuses: dict[str, int], dry_run: bool) -> None:
    """Take back only the priority this process added. A manual node priority is left alone."""
    for txid in txids:
        amount = bonuses.get(txid, 0)
        boosted.discard(txid)
        if amount <= 0:
            continue
        if dry_run:
            print(f"would unboost {txid} delta={-amount}", flush=True)
            bonuses.pop(txid, None)
            continue
        try:
            node.call("prioritisetransaction", [txid, 0, -int(amount)])
        except Exception as exc:
            boosted.add(txid)
            print(f"unboost {txid} skipped: {exc}", flush=True)
            continue
        bonuses.pop(txid, None)
        print(f"unboost {txid} delta={-amount}", flush=True)


def boost_whitelist(
    node: Node, txids: set[str], boosted: set[str], dry_run: bool, want: int,
    spam_delta: int = DEFAULT_DELTA, bonuses: dict[str, int] | None = None,
) -> set[str]:
    """Add mining priority to whitelist transactions. The priority is local and is not relayed.

    Knots refuses priority on a transaction with a dust output, such as the
    zero-value anchor. The same amount is then added to its descendants.
    Returns the transactions whose spam mark was reversed, so a later unmark
    does not add that amount a second time.
    """
    cleared: set[str] = set()
    pending = {txid for txid in txids if txid not in boosted}
    if want < 0 or not pending:
        return cleared
    try:
        current = node.call("getprioritisedtransactions", []) or {}
    except Exception as exc:
        print(f"whitelist priority skipped: {exc}", flush=True)
        return cleared
    if not isinstance(current, dict):
        current = {}

    def have_of(txid: str) -> int:
        row = current.get(txid)
        return int(row.get("fee_delta") or 0) if isinstance(row, dict) else 0

    def give(txid: str) -> None:
        if txid in boosted:
            return
        have = have_of(txid)
        add = whitelist_priority_add(have, want, spam_delta)
        clears = spam_delta < 0 and have <= spam_delta // 2 and add != 0
        if add == 0:
            boosted.add(txid)
            return
        note = f" reversed {have}" if clears else ""
        owed = want if clears else add
        if dry_run:
            print(f"would whitelist {txid} delta=+{add}{note}", flush=True)
            if clears:
                cleared.add(txid)
            if bonuses is not None and want > 0 and owed > 0:
                bonuses[txid] = int(bonuses.get(txid, 0)) + owed
            boosted.add(txid)
            return
        if _priority_add(node, txid, add) == "dust":
            print(f"whitelist {txid} dust output, priority refused", flush=True)
            try:
                kids = node.call("getmempooldescendants", [txid, False]) or []
            except Exception:
                kids = []
            for kid in kids:
                give(str(kid))
        else:
            if clears:
                cleared.add(txid)
            if bonuses is not None and want > 0 and owed > 0:
                bonuses[txid] = int(bonuses.get(txid, 0)) + owed
            print(f"whitelist {txid} delta=+{add}{note}", flush=True)
        boosted.add(txid)

    for txid in sorted(pending):
        try:
            give(txid)
        except Exception as exc:
            print(f"whitelist {txid} skipped: {exc}", flush=True)
    return cleared


def wanted_marks(reasons: dict[str, str | None], children: dict[str, list[str]]) -> dict[str, str]:
    """txid -> reason. A child of a marked tx is marked even with no reason of its own."""
    want: dict[str, str] = {}
    for txid, reason in reasons.items():
        if reason:
            want[txid] = reason
    for txid, reason in list(want.items()):
        if reason.startswith("child of "):
            continue
        for child in children.get(txid) or []:
            if child not in want:
                want[child] = f"child of {reason}"
    return want


def anchor_child_hex(node: Node, parent_txid: str, parent_hex: str, kids: list) -> str:
    """The child that spends this parent's zero-value anchor, not the next tree transaction."""
    try:
        parts = _tx_parts(bytes.fromhex(parent_hex))
    except ValueError:
        return ""
    if not parts:
        return ""
    anchor = next((i for i, (value, script) in enumerate(parts[1]) if value == 0 and script == ANCHOR_SCRIPT), None)
    if anchor is None:
        return ""
    want = bytes.fromhex(parent_txid)[::-1]
    for kid in kids:
        raw_hex = node.call("getrawtransaction", [kid])
        if not isinstance(raw_hex, str):
            continue
        points = tx_input_outpoints(bytes.fromhex(raw_hex)) or []
        if any(prev == want and vout == anchor for prev, vout in points):
            return raw_hex
    return ""


def paid_sets(links: dict[str, set[str]]) -> list[list[str]]:
    """One set per low-fee root. A descendant of another low-fee tx stays in that parent's set."""
    roots = [
        txid for txid in links
        if not any(txid in kids for other, kids in links.items() if other != txid)
    ]
    return [[root] + sorted(links[root]) for root in sorted(roots)]


def scan(
    node: Node,
    flags: dict,
    delta: int,
    dry_run: bool,
    decided: dict[str, str | None],
    marked: dict[str, str],
    whitelist_ids: set[str],
    one_ids: set[str],
    two_ids: set[str],
    rescan: bool,
    packages: list | None = None,
    paid: list | None = None,
    boosted: set[str] | None = None,
    whitelist_delta: int = WHITELIST_DELTA,
    bonuses: dict[str, int] | None = None,
) -> dict[str, int]:
    if boosted is None:
        boosted = set()
    txids = node.call("getrawmempool", [False]) or []
    live = set(txids)
    if rescan:
        decided.clear()
    for gone in [txid for txid in list(decided) if txid not in live]:
        decided.pop(gone, None)
    for gone in [txid for txid in list(whitelist_ids) if txid not in live]:
        whitelist_ids.discard(gone)
    for gone in [txid for txid in list(one_ids) if txid not in live]:
        one_ids.discard(gone)
    for gone in [txid for txid in list(two_ids) if txid not in live]:
        two_ids.discard(gone)
    reasons: dict[str, str | None] = {}
    ark_packages: list[tuple[str, str]] = packages if packages is not None else []
    paid_packages: list[tuple[str, str]] = paid if paid is not None else []
    parents: dict[str, str | None] = {}
    want_parents = wants_prevouts(flags)

    def parent_hex(txid: str) -> str | None:
        if txid not in parents:
            got = node.call("getrawtransaction", [txid])
            parents[txid] = got if isinstance(got, str) else None
        return parents[txid]

    for txid in txids:
        if txid in decided and not rescan:
            reasons[txid] = decided[txid]
            continue
        try:
            entry = node.call("getmempoolentry", [txid]) or {}
            raw_hex = node.call("getrawtransaction", [txid])
            if not isinstance(raw_hex, str):
                continue
            fees = (entry.get("fees") or {}).get("base")
            fee_sat = int(round(float(fees) * 100_000_000)) if fees is not None else None
            weight = entry.get("weight")
            sigops = entry.get("sigops")
            raw = bytes.fromhex(raw_hex)
            package_fee, package_vsize = package_from_entry(entry)
            prevouts = prevout_scripts(raw, parent_hex) if want_parents and single_opreturn(raw) else None
            reason = tx_reject_reason(
                raw, flags, fee=fee_sat,
                weight=int(weight) if isinstance(weight, int) else None,
                sigops=int(sigops) if isinstance(sigops, int) else None,
                package_fee_sat=package_fee, package_vsize=package_vsize,
                prevouts=prevouts,
            )
            if tx_is_ark_whitelist(raw, flags, fee_sat):
                whitelist_ids.add(txid)
                ark_packages.append((raw_hex, txid))
            else:
                whitelist_ids.discard(txid)
            own_vsize = entry.get("vsize")
            if not isinstance(own_vsize, int) and isinstance(weight, int):
                own_vsize = (int(weight) + 3) // 4
            if package_paid_clean(flags, fee_sat, own_vsize if isinstance(own_vsize, int) else None, package_fee, package_vsize, reason):
                paid_packages.append((raw_hex, txid))
            span = whitelist_items(
                raw, flags, fee=fee_sat,
                weight=int(weight) if isinstance(weight, int) else None,
                sigops=int(sigops) if isinstance(sigops, int) else None,
                package_fee_sat=package_fee, package_vsize=package_vsize,
                descendant_count=int(entry.get("descendantcount") or 0),
                prevouts=prevouts,
            )
            if span == 2:
                two_ids.add(txid)
                one_ids.discard(txid)
            elif span == 1:
                one_ids.add(txid)
                two_ids.discard(txid)
            else:
                one_ids.discard(txid)
                two_ids.discard(txid)
        except Exception as exc:
            print(f"skip {txid}: {exc}", flush=True)
            continue
        decided[txid] = reason
        reasons[txid] = reason
        if not dry_run and txid not in marked and already_marked(entry, delta):
            marked[txid] = reason or "marked"
    children: dict[str, list[str]] = {}
    for txid, reason in reasons.items():
        if not reason:
            continue
        try:
            kids = node.call("getmempooldescendants", [txid, False]) or []
        except Exception as exc:
            print(f"descendants {txid}: {exc}", flush=True)
            kids = []
        children[txid] = list(kids)
    want = wanted_marks(reasons, children)
    protected = set(whitelist_ids)
    for txid in list(whitelist_ids):
        try:
            protected.update(node.call("getmempooldescendants", [txid, False]) or [])
        except Exception:
            pass
    for txid in protected:
        want.pop(txid, None)
    # WLS-1 may clear other marks. WLS-2 may not: a paid parent stays out while it,
    # or a descendant it would pull in, is still spam.
    paid_ids: set[str] = set()
    kept_paid: list[tuple[str, str]] = []
    for raw_hex, txid in paid_packages:
        if txid not in live or txid in want:
            continue
        try:
            kids = node.call("getmempooldescendants", [txid, False]) or []
        except Exception:
            kids = []
        if any(str(kid) in want for kid in kids):
            continue
        kept_paid.append((raw_hex, txid))
        paid_ids.add(txid)
    if paid is not None:
        paid[:] = kept_paid
    # A real whitelist still gets the flat priority. Package-paid only removes a
    # spam mark. A clean low-fee parent is left to the node's own package rate.
    white = {txid for txid in (protected | one_ids | two_ids) if txid in live and txid not in want}
    paid_only = {txid for txid in paid_ids if txid in live and txid not in want and txid not in white}
    lift = white | paid_only
    if bonuses is None:
        bonuses = {}
    unboost(
        node,
        [txid for txid in list(boosted) if txid not in live or txid not in lift],
        boosted, bonuses, dry_run,
    )
    cleared = boost_whitelist(node, white, boosted, dry_run, whitelist_delta, delta, bonuses)
    cleared |= boost_whitelist(node, paid_only, boosted, dry_run, 0, delta, bonuses)
    for txid in cleared:
        marked.pop(txid, None)
    for txid, reason in want.items():
        if txid in marked:
            if dry_run and marked[txid] != reason:
                mark(node, txid, delta, reason, dry_run)
            marked[txid] = reason
            continue
        mark(node, txid, delta, reason, dry_run)
        marked[txid] = reason
    for txid in [txid for txid in marked if txid in live and txid not in want]:
        unmark(node, txid, delta, dry_run)
        marked.pop(txid, None)
    blocked = sum(1 for txid in marked if txid in live)
    return {
        "mempool": len(live),
        "blocked": blocked,
        "whitelist": sum(1 for txid in whitelist_ids if txid in live),
        "whitelist_one": sum(1 for txid in one_ids if txid in live),
        "whitelist_two": sum(1 for txid in two_ids if txid in live),
    }


def dry_run_enabled(cfg: dict) -> bool:
    """Live unless the config sets dry_run true. A missing key is not a dry run."""
    return cfg.get("dry_run") is True


def peer_chain_id(node: Node) -> str:
    """Use a fork-specific block; both mainnets report main and share genesis."""
    info = node.call("getblockchaininfo", [])
    network = info["chain"]
    if network == "main":
        if info["blocks"] < 961640:
            return ""
        return f"main:{node.call('getblockhash', [961640])}"
    family = "blake2b" if "difficulty_blake2b" in info else "sha256"
    return f"{network}:{node.call('getblockhash', [0])}:{family}"


def main() -> int:
    _mirror_startos_log()
    cfg_path = Path(sys.argv[1] if len(sys.argv) > 1 else HERE / "config.json")
    cfg = load_json(cfg_path)
    rules_path = Path(cfg.get("rules_file") or "rules.json")
    if not rules_path.is_absolute():
        rules_path = cfg_path.parent / rules_path
    delta = int(cfg.get("fee_delta_sats") or DEFAULT_DELTA)
    if delta >= 0:
        print("fee_delta_sats must be negative", flush=True)
        return 2
    dry_run = dry_run_enabled(cfg)
    if rules_path.is_file():
        migrate_rules_file(rules_path)
    poll = max(2, int(cfg.get("poll_seconds") or 5))
    node = Node(cfg)
    print(
        f"sidecar dry_run={dry_run} delta={delta} rules={rules_path} poll={poll}s",
        flush=True,
    )
    if dry_run:
        print("dry_run is on: the node will not be changed", flush=True)
    decided: dict[str, str | None] = {}
    marked: dict[str, str] = {}
    bonus_file = bonus_path(cfg, cfg_path)
    bonuses = load_bonuses(bonus_file)
    boosted: set[str] = set(bonuses)
    whitelist_ids: set[str] = set()
    one_ids: set[str] = set()
    two_ids: set[str] = set()
    stamp: tuple[int, int] | None = None
    flags: dict = {}
    once = cfg.get("once") is True
    listen = str(cfg.get("listen") or "")
    peers_path, status_path, inbox_path, manual_path = peer_paths(cfg, cfg_path)
    directory = None
    if listen and not once:
        shapes = Path(cfg.get("shapes_file") or "shapes.json")
        if not shapes.is_absolute():
            shapes = cfg_path.parent / shapes
        loaded = shape_catalog.load(shapes, cfg_path.parent)
        catalog = int(loaded.get("version") or 1)
        catalog_shapes = loaded["shapes"]
        carries = cfg.get("carries") if isinstance(cfg.get("carries"), list) else None
        directory = Directory(
            str(cfg.get("name") or "sidecar"), listen, catalog, peers_path, carries,
            chain_id=peer_chain_id(node), announce=str(cfg.get("announce") or ""), commit=str(cfg.get("commit") or ""),
        )
        directory.catalog_shapes = catalog_shapes

        def refresh_bans() -> None:
            """The node's bans apply to dials, saved peers, and addresses offered to other sidecars.

            A failed listbanned leaves the last list in place, so a node hiccup does not
            put a banned address back. StartOS and Umbrel both use this call.
            """
            try:
                rows = node.call("listbanned", []) or []
            except Exception as exc:
                print(f"ban list failed: {exc}", flush=True)
                return
            directory.set_bans(rows)
        if cfg.get("inbox_file"):
            inbox_path = Path(str(cfg.get("inbox_file")))
            if not inbox_path.is_absolute():
                inbox_path = cfg_path.parent / inbox_path
        directory.inbox_path = inbox_path
        try:
            previous = load_json(peers_path).get("self", {}) if peers_path.is_file() else {}
        except (OSError, ValueError):
            previous = {}
        if previous.get("chain_id") != directory.chain_id:
            directory.publish_inbox()
        refresh_bans()
        directory.start()
        configured = [str(item) for item in cfg.get("peers") or []]
        local_path = cfg_path.parent / "sift-local.json"

        def read_local() -> dict:
            try:
                loaded = json.loads(local_path.read_text())
            except (OSError, json.JSONDecodeError):
                loaded = {}
            if not isinstance(loaded, dict):
                loaded = {}
            loaded.setdefault("search_port_plus_2", True)
            loaded["port_offset"] = port_offset(loaded.get("port_offset", 4))
            loaded.setdefault("accept_packages", False)
            loaded.setdefault("import_received", False)
            return loaded

        def read_manual() -> list[str]:
            try:
                loaded = json.loads(manual_path.read_text())
            except (OSError, json.JSONDecodeError):
                return []
            if not isinstance(loaded, list):
                return []
            return [str(item) for item in loaded if isinstance(item, str)]

        probes_path = cfg_path.parent / (peers_path.stem + ".probes.json")

        def load_probes() -> dict[str, float]:
            try:
                loaded_probes = json.loads(probes_path.read_text())
            except (OSError, json.JSONDecodeError):
                return {}
            if not isinstance(loaded_probes, dict):
                return {}
            stamps = {}
            for key, value in loaded_probes.items():
                if isinstance(value, (int, float)):
                    stamps[str(key)] = float(value)
            return stamps

        def save_probes(stamps: dict[str, float]) -> None:
            tmp = probes_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(stamps, indent=2) + "\n")
            tmp.replace(probes_path)

        def find_peers() -> None:
            next_search = 0.0
            while True:
                local = read_local()
                now = time.time()
                if not local.get("search_now") and now < next_search:
                    time.sleep(2)
                    continue
                refresh_bans()
                targets = [address for address in configured if not directory._banned(address)]
                targets.extend(address for address in read_manual() if not directory._banned(address))
                peers: list[dict] = []
                if local.get("search_port_plus_2", True):
                    try:
                        peers = node.call("getpeerinfo", []) or []
                    except Exception as exc:
                        print(f"peer list failed: {exc}", flush=True)
                        peers = []
                if local.get("search_port_plus_2", True):
                    found = outbound_sidecar_addrs(peers, local.get("port_offset", 4))
                    stamps = load_probes()
                    banned_stamps = [key for key in stamps if directory._banned(key)]
                    for key in banned_stamps:
                        del stamps[key]
                    if banned_stamps:
                        save_probes(stamps)
                    due = [
                        address for address in found
                        if not directory._banned(address) and probe_is_due(stamps.get(address, 0), now)
                    ]
                    if due:
                        picked = due[0]
                        stamps[picked] = now
                        save_probes(stamps)
                        targets.append(picked)
                        print(f"probe {picked}", flush=True)
                seen: set[str] = set()
                for address in targets:
                    if address in seen or address == listen or address == directory.announce:
                        continue
                    seen.add(address)
                    directory.dial(address)
                if local.get("search_now"):
                    local["search_now"] = False
                    tmp = local_path.with_suffix(".json.tmp")
                    tmp.write_text(json.dumps(local, indent=2) + "\n")
                    tmp.replace(local_path)
                next_search = time.time() + max(poll, 15)
                time.sleep(2)

        threading.Thread(target=find_peers, name="sidecar-find", daemon=True).start()
    if not once:
        threading.Thread(
            target=node_filter_loop,
            args=(node, cfg_path.parent / "sift-local.json"),
            name="sidecar-node-filter",
            daemon=True,
        ).start()
    while True:
        try:
            now = rules_stamp(rules_path)
            rescan = stamp is None or now != stamp
            if rescan:
                flags = load_json(rules_path)
                stamp = now
                print("rules loaded", flush=True)
            local = board.read_local()
            if directory is not None:
                if peer_chain_id(node) != directory.chain_id:
                    print("Node chain changed; restarting peer discovery", flush=True)
                    directory.stop()
                    return 1
                host = str(local.get("publish_host") or "")
                port = local.get("publish_port") or ""
                announce = f"{host}:{port}" if host and port else str(cfg.get("announce") or "")
                directory.set_identity(str(local.get("name") or cfg.get("name") or ""), announce)
            found_packages: list[tuple[str, str]] = []
            found_paid: list[tuple[str, str]] = []
            before_bonuses = dict(bonuses)
            counts = scan(
                node, flags, delta, dry_run, decided, marked, whitelist_ids, one_ids, two_ids,
                rescan, found_packages, found_paid, boosted, int(local.get("whitelist_delta_sats") or 0),
                bonuses,
            )
            if bonuses != before_bonuses and not dry_run:
                save_bonuses(bonus_file, bonuses)
            if directory is not None:
                open_shapes = set()
                if flags.get("whitelist_ark_zero_anchor") is True:
                    open_shapes.add("WLS-1")
                if flags.get("whitelist_package_paid") is True:
                    open_shapes.add("WLS-2")
                directory.set_open_shapes(open_shapes)
                for raw_hex, txid in found_packages:
                    try:
                        kids = node.call("getmempooldescendants", [txid, False]) or []
                    except Exception:
                        kids = []
                    directory.add_package("WLS-1", raw_hex, anchor_child_hex(node, txid, raw_hex, kids), local=True)
                raws = {txid: raw_hex for raw_hex, txid in found_paid}
                links = {}
                for txid in raws:
                    try:
                        kids = node.call("getmempooldescendants", [txid, False]) or []
                    except Exception:
                        kids = []
                    links[txid] = set(kids)
                for group in paid_sets(links):
                    hexes = []
                    for txid in group:
                        raw_hex = raws.get(txid)
                        if raw_hex is None:
                            fetched = node.call("getrawtransaction", [txid])
                            raw_hex = fetched if isinstance(fetched, str) else ""
                        if not raw_hex:
                            hexes = []
                            break
                        hexes.append(raw_hex)
                    if len(hexes) < 2:
                        continue
                    directory.add_package("WLS-2", hexes[0], hexes[1], hexes[2:], local=True)
                if dry_run:
                    directory.pending_submit.clear()
                else:
                    submit_pending(node, directory)
            peers_sent = 0
            if peers_path.is_file():
                try:
                    peer_rows = json.loads(peers_path.read_text())
                    peers_sent = sum(1 for row in peer_rows.get("peers") or [] if row.get("accept"))
                except (json.JSONDecodeError, OSError):
                    peers_sent = 0
            status_path.write_text(json.dumps({
                "mempool": counts["mempool"],
                "blocked": counts["blocked"],
                "whitelist": counts["whitelist"],
                "whitelist_one": counts["whitelist_one"],
                "whitelist_two": counts["whitelist_two"],
                "peers_sent": peers_sent,
            }) + "\n")
        except Exception as exc:
            print(f"scan failed: {exc}", flush=True)
            if once:
                return 1
        if once:
            return 0
        time.sleep(poll)


if __name__ == "__main__":
    raise SystemExit(main())
