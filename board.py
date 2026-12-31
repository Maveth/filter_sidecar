"""Shape catalog, live rules, and the mark log for the Sift page.

change_shape updates the rules file values the page is allowed to change.
It does not dial a peer or insert a transaction.
"""
from __future__ import annotations

from functools import lru_cache
import json
import re
import os
import subprocess
import time
from pathlib import Path

import shape_catalog
import spamcore

# Catalog id -> rules.json key that turns that check on.
# These rules are already on in Knots. A sidecar rule outside this set is extra.
NODE_RULES = {
    "rejectparasites",
    "rejectrunestones",
    "rejectcounterparty",
    "rejectstamps",
    "rejectfakemultisig",
    "rejectdeadbranches",
    "rejectbareenvelopes",
    "dust_sat_per_kvb",
}

LIVE_RULE = {
    "ark-exit": "whitelist_ark_zero_anchor",
    "cat21": "rejectparasites",
    "runestone": "rejectrunestones",
    "counterparty": "rejectcounterparty",
    "stamps": "rejectstamps",
    "fake-multisig": "rejectfakemultisig",
    "unverified-key": "sift_unverified_key",
    "dead-branch": "rejectdeadbranches",
    "bare-envelope": "rejectbareenvelopes",
    "json-token": "rejecttokenmessages",
    "omni": "rejecttokenmessages",
    "dust-p2wsh-run": "rejectfakeoutputs",
    "dust-output": "dust_sat_per_kvb",
    "min-fee": "minfeerate_sat_vb",
    "fan-out": "rejectfanout",
    "dust-spray": "rejectdustspray",
    "opreturn-stack": "rejectopreturnstack",
    "data-heavy": "rejectheavytapscript",
    "opreturn-text": "rejectopreturntext",
    "opreturn-data": "rejectopreturndata",
    "swap-memo": "rejectswapmemo",
    "babylon-tag": "rejectbabylon",
    "core-dao-tag": "rejectcoredao",
    "bare-inscription": "rejectbareinscription",
    "bip47-notice": "rejectbip47",
    "acme-p2wsh": "rejectacme",
    "stacks-commit": "rejectstacks",
    "inscription": "rejectinscription",
    "many-sigs": "rejectmanysigs",
    "dust-sweep": "whitelist_dust_sweep",
    "lightning-anchor-sweep": "whitelist_lightning_anchor_sweep",
    "p2a-sweep": "whitelist_p2a_sweep",
    "powpeg-flyover": "whitelist_powpeg",
    "package-paid": "whitelist_package_paid",
    "empty-runestone": "whitelist_empty_runestone",
    "commitment-32": "whitelist_commitment_32",
    "empty-opreturn": "whitelist_empty_opreturn",
    "consolidation": "whitelist_consolidation",
    "miniscript-behind-check": "whitelist_miniscript_behind_check",
    "liquid-federation": "whitelist_liquid_federation",
    "bolt3-to-local": "whitelist_bolt3_to_local",
    "bolt3-htlc": "whitelist_bolt3_htlc",
    "lnd-revocation": "whitelist_lnd_revocation",
    "phoenix-swap-in": "whitelist_phoenix_swap_in",
    "boltz-swap": "whitelist_boltz_swap",
    "selector-federation": "whitelist_selector_federation",
    "legacy-p2sh-multisig": "whitelist_legacy_p2sh_multisig",
    "tapscript-threshold": "whitelist_tapscript_threshold",
    "tagged-key": "whitelist_tagged_key",
}

# A spam row names the whitelist that can put a matching transaction back.
EXEMPTS = {
    "dust-output": ("ark-exit", "consolidation"),
    "dust-spray": ("ark-exit", "consolidation"),
    "min-fee": ("ark-exit", "package-paid"),
    "runestone": ("empty-runestone",),
    "opreturn-text": ("commitment-32", "empty-opreturn", "dust-sweep", "lightning-anchor-sweep", "p2a-sweep"),
    "opreturn-data": ("commitment-32", "empty-opreturn", "dust-sweep", "lightning-anchor-sweep", "p2a-sweep"),
    "opreturn-stack": ("commitment-32", "empty-opreturn"),
    "fake-multisig": ("powpeg-flyover", "legacy-p2sh-multisig"),
    "unverified-key": ("tapscript-threshold",),
}

# A Knots option that defaults on. The shape cannot be turned off while this
# node still has that option on and the rules file has the check on.
LOCKED_BY_NODE = {
    "cat21": "rejectparasites",
    "runestone": "rejectparasites",
    "counterparty": "rejectparasites",
    "stamps": "rejectparasites",
    "dead-branch": "rejectdeadbranches",
}

# bitcoin.conf key shown on the card. Not every shape has one.
CONF_KEY = {
    "cat21": "rejectparasites",
    "runestone": "rejectparasites",
    "counterparty": "rejectparasites",
    "stamps": "rejectparasites",
    "dead-branch": "rejectdeadbranches",
    "json-token": "rejecttokens",
    "omni": "rejecttokens",
    "dust-output": "dustrelayfee",
    "min-fee": "blockmintxfee",
}

def _existing_conf(raw: object) -> Path | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    path = Path(raw.strip())
    return path if path.is_file() else None


def _conf_from_config(path: Path) -> Path | None:
    """The node's own bitcoin.conf, beside its cookie or named in config.json."""
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    named = _existing_conf(data.get("bitcoin_conf"))
    if named is not None:
        return named
    cookie = data.get("cookie_file")
    if not isinstance(cookie, str) or not cookie.strip():
        return None
    return _existing_conf(str(Path(cookie.strip()).parent / "bitcoin.conf"))


def _conf_from_map(log_path: Path, map_path: Path) -> Path | None:
    try:
        table = json.loads(map_path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(table, dict):
        return None
    return _existing_conf(table.get(Path(log_path).name))


def node_conf_path(log_path: Path, map_path: Path | None = None) -> Path | None:
    """Path of the bitcoin.conf for the node this page watches.

    The file next to the RPC cookie is the node's own conf. bitcoin_conf in
    config.json is that same file when the cookie is not on this machine.
    node-paths.json is only a fallback for a datadir laid out some other way.
    """
    named = _existing_conf(os.environ.get("SIFT_BITCOIN_CONF"))
    if named is not None:
        return named
    found = _conf_from_config(log_path.with_name("config.json"))
    if found is not None:
        return found
    table = map_path if map_path is not None else Path(__file__).resolve().parent / "node-paths.json"
    return _conf_from_map(log_path, table)
CONF_LINES = (
    "dustrelayfee",
    "minrelaytxfee",
    "blockmintxfee",
    "rejectparasites",
    "rejecttokens",
    "rejectdeadbranches",
    "datacarrier",
    "datacarriersize",
)
DUST_DEFAULT_SAT_VB = 3.0
MINFEE_DEFAULT_SAT_VB = 1.0

# What one shape's check returns from spamcore, and the flags that turn only
# that check on. A preview clears the other reject switches first.
PREVIEW = {
    "cat21": ("parasite", {"rejectparasites": True}),
    "runestone": ("runestone", {"rejectrunestones": True}),
    "counterparty": ("token", {"rejectcounterparty": True}),
    "stamps": ("token", {"rejectstamps": True}),
    "fake-multisig": ("fakemultisig", {"rejectfakemultisig": True}),
    "unverified-key": ("unverifiedkey", {"sift_unverified_key": True}),
    "dead-branch": ("deadbranch", {"rejectdeadbranches": True}),
    "bare-envelope": ("bareenvelope", {"rejectbareenvelopes": True}),
    "json-token": ("token", {"rejecttokenmessages": True}),
    "omni": ("token", {"rejecttokenmessages": True}),
    "dust-p2wsh-run": ("fakeoutput", {"rejectfakeoutputs": True}),
    "dust-output": ("dust", {}),
    "min-fee": ("minfeerate", {}),
    "opreturn-text": ("datacarrier", {"datacarrier": False}),
    "opreturn-data": ("datacarrier", {"datacarrier": False}),
    "many-sigs": ("bytespersigop", {}),
    "fan-out": ("fanout", {}),
    "dust-spray": ("dustspray", {}),
    "opreturn-stack": ("opreturnstack", {}),
    "data-heavy": ("heavytapscript", {}),
    "opreturn-text": ("opreturntext", {}),
    "opreturn-data": ("opreturndata", {}),
    "swap-memo": ("swapmemo", {}),
    "babylon-tag": ("babylon", {}),
    "core-dao-tag": ("coredao", {}),
    "bare-inscription": ("bareinscription", {"rejectbareinscription": True}),
    "bip47-notice": ("bip47", {"rejectbip47": True}),
    "acme-p2wsh": ("acme", {"rejectacme": True}),
    "stacks-commit": ("stacks", {"rejectstacks": True}),
    "inscription": ("inscription", {"rejectinscription": True}),
    "many-sigs": ("manysigs", {}),
}

# Numeric lines on a shape. Apply writes them. Test uses the slider positions.
SLIDERS = {
    "fan-out": (
        {"key": "fanout_outputs_min", "label": "Kept outputs", "min": 2, "max": 80, "step": 1, "default": 25},
        {"key": "fanout_inputs_max", "label": "Inputs at most", "min": 1, "max": 8, "step": 1, "default": 2},
        {"key": "fanout_output_sat_max", "label": "Each output under", "min": 0, "max": 100000000, "step": 1, "default": 0},
    ),
    "dust-spray": (
        {"key": "dustspray_count_min", "label": "Outputs under the line", "min": 2, "max": 200, "step": 1, "default": 10},
        {"key": "dustspray_sat_max", "label": "Under this many sats", "min": 1, "max": 10000, "step": 1, "default": 1000},
    ),
    "opreturn-stack": (
        {"key": "opreturn_count_min", "label": "OP_RETURN outputs", "min": 2, "max": 20, "step": 1, "default": 2},
    ),
    "data-heavy": (
        {"key": "tapscript_bytes_min", "label": "Tapscript bytes", "min": 1, "max": 10000, "step": 1, "default": 521},
        {"key": "datacarriersize", "label": "Bytes allowed", "min": 0, "max": 83, "step": 1, "default": 0,
         "warn_above": 42, "warn": "Above 42, Cesspool counts this as spam."},
        {"key": "datacarriercost", "label": "Data carrier cost", "min": 0, "max": 16, "step": 1, "default": 1},
    ),
    "opreturn-text": (
        {"key": "datacarriersize", "label": "Bytes allowed", "min": 0, "max": 83, "step": 1, "default": 0,
         "warn_above": 42, "warn": "Above 42, Cesspool counts this as spam."},
    ),
    "opreturn-data": (
        {"key": "datacarriersize", "label": "Bytes allowed", "min": 0, "max": 83, "step": 1, "default": 0,
         "warn_above": 42, "warn": "Above 42, Cesspool counts this as spam."},
    ),
    "dust-p2wsh-run": (
        {"key": "fakeoutput_count_min", "label": "Same-value outputs", "min": 2, "max": 20, "step": 1, "default": 3},
        {"key": "fakeoutput_sat_max", "label": "Sats at most", "min": 1, "max": 5000, "step": 1, "default": 546},
    ),
    "consolidation": (
        {"key": "consolidation_inputs_min", "label": "Inputs at least", "min": 2, "max": 80, "step": 1, "default": 25},
        {"key": "consolidation_outputs_max", "label": "Kept outputs at most", "min": 1, "max": 10, "step": 1, "default": 3},
    ),
    "many-sigs": (
        {"key": "manysigs_min", "label": "Signature checks", "min": 1, "max": 1000, "step": 1, "default": 100},
        {"key": "bytespersigop", "label": "Bytes per sigop", "min": 0, "max": 100, "step": 1, "default": 20},
        {"key": "maxtxlegacysigops", "label": "Legacy sigop cap", "min": 0, "max": 8000, "step": 50, "default": 2500},
    ),
    "fake-multisig": (
        {"key": "fakemultisig_keys", "label": "Keys allowed", "min": 1, "max": 10, "step": 1, "default": 10},
    ),
    "dust-sweep": (
        {"key": "dustsweep_payload_max", "label": "OP_RETURN bytes at most", "min": 0, "max": 80, "step": 1, "default": 4},
    ),
    "lightning-anchor-sweep": (
        {"key": "lightning_sweep_payload_max", "label": "OP_RETURN bytes at most", "min": 0, "max": 80, "step": 1, "default": 3},
    ),
    "p2a-sweep": (
        {"key": "p2a_sweep_payload_max", "label": "OP_RETURN bytes at most", "min": 0, "max": 80, "step": 1, "default": 4},
    ),
    "package-paid": (
        {"key": "package_paid_sat_vb", "label": "Package at least", "min": 1, "max": 10, "step": 1, "default": 1},
    ),
}

# Settings besides the main switch. The options popup edits these.
EXTRA_KEYS = {
    "dust-output": ("permitephemeral",),
    "opreturn-text": ("datacarrier", "datacarrierfullcount"),
    "opreturn-data": ("datacarrier", "datacarrierfullcount"),
}


def _slider_value(rules: dict, spec: dict) -> int:
    raw = rules.get(spec["key"])
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raw = spec["default"]
    return int(raw)


def _slider_rows(rules: dict, shape_id: str) -> list[dict]:
    rows = []
    for spec in SLIDERS.get(shape_id, ()):
        row = {
            "key": spec["key"],
            "label": spec["label"],
            "min": spec["min"],
            "max": spec["max"],
            "step": spec["step"],
            "value": _slider_value(rules, spec),
        }
        if "warn_above" in spec:
            row["warn_above"] = spec["warn_above"]
            row["warn"] = spec["warn"]
        rows.append(row)
    return rows


CESSPOOL = "https://cesspool.lol/guide/"
# Heading ids on the field guide. A cesspool row without an entry stays on the index.
CESSPOOL_SECTION = {
    "WLS-3": "commitment",
    "WLS-4": "runes-empty",
    "WLS-5": "opreturn-empty",
    "WLS-6": "ln-anchor-sweep",
    "WLS-7": "p2a-sweep",
    "WLS-8": "dust-sweep",
    "WLS-9": "powpeg-flyover",
    "SFS-2": "runes",
    "SFS-3": "counterparty",
    "SFS-4": "olga",
    "SFS-5": "fake-multisig",
    "SFS-6": "dead-branch",
    "SFS-7": "bare-envelope",
    "SFS-8": "bare-inscription",
    "SFS-9": "witness-data",
    "SFS-10": "swap-memo",
    "SFS-11": "token-json",
    "SFS-12": "omni",
    "SFS-13": "babylon",
    "SFS-14": "coredao",
    "SFS-15": "stacks",
    "SFS-16": "bip47",
    "SFS-17": "olga-acme",
    "SFS-18": "p2wsh-run",
    "SFS-19": "taproot-offcurve",
    "SFS-20": "fake-hash",
    "SFS-21": "fake-output",
    "SFS-22": "opreturn-text",
    "SFS-23": "opreturn-data",
}
GBT = "https://bitcoin-blake.github.io/gbt-rules/schema/"


def rule_is_on(rules: dict, key: str) -> bool:
    if key == "dust_sat_per_kvb":
        value = rules.get(key)
        return isinstance(value, int) and value > 0
    return rules.get(key) is True


@lru_cache(maxsize=4)
def _slug_table(path: Path, additions: Path, stamps: tuple[int, int]) -> dict:
    table = {}
    for shape in shape_catalog.load(path, include_private=False)["shapes"]:
        slug = shape.get("slug") or shape["id"]
        table[shape["id"]] = table[slug] = slug
    return table


def slug_of(shape_id: str) -> str:
    """SFS-1 and the old name both resolve to the name the rules use."""
    path = Path(__file__).resolve().parent / "shapes.json"
    additions = shape_catalog.downloads_path(path, shape_catalog.state_dir(path))
    stamps = tuple(p.stat().st_mtime_ns if p.is_file() else 0 for p in (path, additions))
    return _slug_table(path, additions, stamps).get(shape_id, shape_id)


def load_shapes(path: Path) -> list[dict]:
    return shape_catalog.load(path)["shapes"]


def load_package_counts(log_path: Path) -> tuple[int, int]:
    """Verified packages received, then packages sent. One hash counts once."""
    path = log_path.with_suffix(".peers.traffic.json")
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return 0, 0
    if not isinstance(data, dict):
        return 0, 0
    incoming = data.get("in") if isinstance(data.get("in"), list) else []
    outgoing = data.get("out") if isinstance(data.get("out"), list) else []
    return len(dict.fromkeys(incoming)), len(dict.fromkeys(outgoing))


def load_package_rows(log_path: Path, key: str) -> list[dict]:
    """Sent or received package rows. One row per hash."""
    path = log_path.with_suffix(".peers.traffic.json")
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    rows = data.get(key)
    if not isinstance(rows, list):
        return []
    found = []
    seen = set()
    for item in rows:
        if not isinstance(item, dict) or not item.get("id") or item["id"] in seen:
            continue
        seen.add(item["id"])
        found.append({
            "id": item.get("id") or "",
            "shape": item.get("shape") or "",
            "parent": item.get("parent") or "",
            "child": item.get("child") or "",
            "to": item.get("to") or "",
            "when": item.get("when") or "",
        })
    return found


def load_sent(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    data = json.loads(path.read_text())
    if not isinstance(data, list):
        return []
    rows = []
    for item in data:
        if not isinstance(item, dict):
            continue
        rows.append({
            "id": item.get("id") or "",
            "parent": item.get("parent") or "",
            "child": item.get("child") or "",
            "to": item.get("to") or "",
            "when": item.get("when") or "",
        })
    return rows


_MARK_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+")


def parse_marks(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        body = _MARK_STAMP.sub("", line.strip())
        dry = False
        if body.startswith("would mark "):
            rest = body[len("would mark "):]
            dry = True
        elif body.startswith("marked "):
            rest = body[len("marked "):]
        else:
            continue
        txid, _, tail = rest.partition(" ")
        if len(txid) != 64:
            continue
        reason, sep, _delta = tail.rpartition(" delta=")
        if not sep:
            reason = tail
        rows.append({"txid": txid, "reason": reason.strip(), "dry_run": dry})
    return rows


def stopped_from_log(path: Path, recent: int = 40) -> dict:
    if not path.is_file():
        return {"total": 0, "by_reason": [], "recent": [], "log": str(path)}
    marks = [row for row in parse_marks(path.read_text(errors="replace")) if not row["dry_run"]]
    counts: dict[str, int] = {}
    for row in marks:
        counts[row["reason"]] = counts.get(row["reason"], 0) + 1
    by_reason = [{"reason": reason, "count": count} for reason, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]
    tail = marks[-recent:]
    tail.reverse()
    return {
        "total": len(marks),
        "by_reason": by_reason,
        "recent": [{"txid": row["txid"], "reason": row["reason"]} for row in tail],
        "log": str(path),
    }


def btc_per_kvb_to_sat_vb(text: str | None) -> float | None:
    try:
        return round(float(text) * 100_000, 8)
    except (TypeError, ValueError):
        return None


def _conf_on(text: str | None, default: bool = True) -> bool:
    if text is None:
        return default
    return text.strip().lower() in {"1", "true", "yes"}


def _read_conf(path: Path) -> dict[str, str]:
    try:
        text = path.read_text()
    except PermissionError:
        pattern = "^(" + "|".join(CONF_LINES) + ")="
        done = subprocess.run(
            ["sudo", "-n", "grep", "-E", pattern, str(path)],
            check=False,
            capture_output=True,
            text=True,
        )
        text = done.stdout if done.returncode in (0, 1) else ""
    except OSError:
        text = ""
    found = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key in CONF_LINES:
            found[key] = value.strip()
    return found


def load_node_policy(log_path: Path) -> dict:
    """Fee lines and the spam switches for the node this page watches."""
    path = node_conf_path(log_path)
    conf = _read_conf(path) if path is not None else {}
    dust = btc_per_kvb_to_sat_vb(conf.get("dustrelayfee"))
    relay = btc_per_kvb_to_sat_vb(conf.get("minrelaytxfee"))
    mintx = btc_per_kvb_to_sat_vb(conf.get("blockmintxfee"))
    return {
        "rejectparasites": _conf_on(conf.get("rejectparasites"), False),
        "rejecttokens": _conf_on(conf.get("rejecttokens"), False),
        "rejectdeadbranches": _conf_on(conf.get("rejectdeadbranches"), False),
        "dust_sat_vb": dust if conf.get("dustrelayfee") else None,
        "dust_line": _conf_line("dustrelayfee", conf),
        "relay_sat_vb": relay if conf.get("minrelaytxfee") else None,
        "relay_line": _conf_line("minrelaytxfee", conf),
        "mintx_sat_vb": mintx if conf.get("blockmintxfee") else None,
        "mintx_line": _conf_line("blockmintxfee", conf),
        "lines": {key: conf[key] for key in CONF_LINES if key in conf},
    }


def node_conf_view(log_path: Path) -> dict:
    """Policy lines from this node's bitcoin.conf. Passwords are not included.

    found is false when this machine has no conf file for the node. An empty
    text with found true means the file is there and sets none of the watched keys.
    """
    path = node_conf_path(log_path)
    if path is None:
        return {"text": "", "found": False}
    conf = _read_conf(path)
    text = "\n".join(f"{key}={conf[key]}" for key in CONF_LINES if key in conf)
    return {"text": text, "found": True}


def current_node_conf(log_path: Path) -> str:
    """Policy lines from this node's bitcoin.conf. Passwords are not included."""
    return str(node_conf_view(log_path)["text"])


def _conf_line(key: str, conf: dict) -> str:
    if key not in conf:
        return ""
    return f"{key}={conf[key]}"


GITHUB_SHAPE = "https://github.com/Maveth/filter_sidecar/blob/main/shapes/{shape_id}.json"


def sources_for(row: dict) -> list[dict]:
    """The shape file on GitHub, then any other page that describes the same row."""
    found: list[dict] = []
    shape_id = str(row.get("id") or "")
    if shape_id:
        found.append({"label": "github", "url": GITHUB_SHAPE.format(shape_id=shape_id)})
    label, url = source_of(str(row.get("from") or ""))
    if url and url not in {item["url"] for item in found}:
        short = label.split(" ")[0] if label else "source"
        if short.startswith("cesspool"):
            short = "cesspool"
            section = CESSPOOL_SECTION.get(shape_id)
            if section:
                url = CESSPOOL + "#" + section
        elif short.startswith("gbt"):
            short = "gbt"
        elif short.startswith("knots") or short.startswith("Knots"):
            short = "knots"
        found.append({"label": short, "url": url})
    return found


def source_of(origin: str) -> tuple[str, str]:
    text = (origin or "").strip()
    number = ""
    mark = "Knots #"
    if mark in text:
        tail = text.split(mark, 1)[1]
        number = "".join(ch for ch in tail if ch.isdigit())
    if number:
        return text, f"https://github.com/bitcoinknots/bitcoin/pull/{number}"
    if text.startswith("cesspool"):
        return "cesspool", CESSPOOL
    if text.startswith("gbt-rules"):
        rest = text.split(" ", 1)[1] if " " in text else ""
        return text, GBT + ("#" + rest if rest else "")
    if text.startswith("knots"):
        option = text.replace("knots -", "", 1).strip()
        return text, GBT + ("#knots-" + option if option else "")
    if text == "ours":
        return "ours", ""
    return text, ""


def _sat_vb(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def spam_cards(shapes: list[dict], rules: dict, node: dict, whitelist_titles: dict[str, str] | None = None, whitelist_ids: dict[str, str] | None = None) -> list[dict]:
    rows = [
        shape_row(shape, rules)
        for shape in shapes
        if shape.get("kind") == "spam" and shape.get("slug") != "min-fee"
    ]
    dust_at = next(
        (i for i, row in enumerate(rows) if (row.get("slug") or row.get("id")) == "dust-output"),
        len(rows) - 1,
    )
    rows.insert(dust_at + 1, _min_fee_row(rules))
    titles: dict[str, list[str]] = {}
    for row in rows:
        if row.get("rule"):
            titles.setdefault(row["rule"], []).append(row["title"])
    faced = []
    for n, row in enumerate(rows, start=1):
        faced.append(_face(row, n, rules, node, titles, whitelist_titles or {}, whitelist_ids or {}))
    return faced


def _spam_by_slug(shapes: list[dict]) -> dict[str, dict]:
    found = {}
    for shape in shapes:
        if shape.get("kind") != "spam":
            continue
        slug = shape.get("slug") or shape["id"]
        found[slug] = {"id": slug, "title": shape.get("title") or slug, "shape": shape["id"]}
    return found


def _overrides_for(slug: str, spam: dict[str, dict]) -> list[dict]:
    """Spam rows this whitelist can lift, in catalog order."""
    rows = []
    for spam_slug, whites in EXEMPTS.items():
        if slug not in whites:
            continue
        rows.append(spam.get(spam_slug) or {"id": spam_slug, "title": spam_slug, "shape": ""})
    return rows


def whitelist_cards(shapes: list[dict], rules: dict) -> tuple[list[dict], dict[str, str], dict[str, str]]:
    """Same row shape as spam. A rule can be turned on. Test counts what it puts back."""
    rows = [shape_row(shape, rules) for shape in shapes if shape.get("kind") == "whitelist"]
    spam = _spam_by_slug(shapes)
    titles = {}
    shape_ids = {}
    for row in rows:
        titles[row["id"]] = row["title"]
        slug = row.get("slug") or row["id"]
        titles[slug] = row["title"]
        shape_ids[row["id"]] = row["id"]
        shape_ids[slug] = row["id"]
    faced = []
    for n, row in enumerate(rows, start=1):
        label, url = source_of(row.get("from") or "")
        key = row.get("rule") or ""
        item = dict(row)
        item.update({
            "n": n,
            "options": [],
            "conf": [],
            "also": [],
            "source_label": label,
            "source_url": url,
            "sources": sources_for(row),
            "exempt": _overrides_for(row.get("slug") or row["id"], spam),
            "control": "bool" if key else "none",
            "active": rule_is_on(rules, key) if key else False,
            "test": bool(key),
            "sliders": _slider_rows(rules, row.get("slug") or row["id"]),
        })
        faced.append(item)
    return faced, titles, shape_ids


def _min_fee_row(rules: dict) -> dict:
    key = "minfeerate_sat_vb"
    value = rules.get(key)
    return {
        "id": "SFS-28",
        "slug": "min-fee",
        "title": "Minimum fee",
        "kind": "spam",
        "carry": "definition",
        "from": "knots -blockmintxfee",
        "checker": "min-fee",
        "schema": {"mark_below_sat_vb": value},
        "note": "Mark a transaction under this fee so the node leaves it out of the block. It stays in the mempool.",
        "insert": None,
        "live": _sat_vb(value) is not None and value > 0,
        "rule": key,
        "owner": "sidecar",
        "catalog": False,
    }


def _face(row: dict, n: int, rules: dict, node: dict, titles: dict[str, list[str]], whitelist_titles: dict[str, str], whitelist_ids: dict[str, str] | None = None) -> dict:
    label, url = source_of(row.get("from") or "")
    others = [title for title in titles.get(row.get("rule") or "", []) if title != row.get("title")]
    faced = dict(row)
    faced["n"] = n
    faced["catalog"] = row.get("catalog", True)
    faced["description"] = row.get("note") or "No description yet."
    faced["source_label"] = label
    faced["source_url"] = url
    faced["sources"] = sources_for(row)
    faced["also"] = others
    faced["conf"] = _conf_for(row["id"], node)
    control, active, sat_vb, floor, node_vb, default_vb = _control(row, rules, node)
    faced["control"] = control
    faced["active"] = active
    faced["sat_vb"] = sat_vb
    faced["floor_sat_vb"] = floor
    faced["node_sat_vb"] = node_vb
    faced["default_sat_vb"] = default_vb
    faced["below_default"] = node_vb is not None and default_vb is not None and node_vb < default_vb
    ids = whitelist_ids or {}
    faced["exempt"] = [
        {"id": wid, "title": whitelist_titles.get(wid, wid), "shape": ids.get(wid, "")}
        for wid in EXEMPTS.get(row.get("slug") or row["id"], ())
    ]
    faced["options"] = _options(row["id"], rules)
    # A Knots lock already drops the match, so there is nothing to preview.
    # A raise dial can still go higher inside Sift, and that preview is useful.
    faced["test"] = (row.get("slug") or row["id"]) in PREVIEW and control != "locked"
    faced["sliders"] = _slider_rows(rules, row.get("slug") or row["id"])
    return faced


def _options(shape_id: str, rules: dict) -> list[dict]:
    shape_id = slug_of(shape_id)
    import settings as ruleset
    known = {field["key"]: field for field in ruleset.RULE_FIELDS}
    rows = []
    for key in EXTRA_KEYS.get(shape_id, ()):
        field = known.get(key)
        if not field:
            continue
        rows.append({
            "key": key,
            "label": field["label"],
            "type": field["type"],
            "help": field["help"],
            "value": rules.get(key),
        })
    return rows


def preview_flags(rules: dict, shape_id: str, sat_vb: float | None, proposal: dict | None = None) -> tuple[dict, str]:
    shape_id = slug_of(shape_id)
    """Rules with only this shape's check turned on, and the reason it returns."""
    found = PREVIEW.get(shape_id)
    if not found:
        raise ValueError("this shape is not checked against the mempool yet")
    reason, turn_on = found
    flags = dict(rules)
    for key in list(flags):
        if key.startswith("reject"):
            flags[key] = False
    flags["datacarrier"] = True
    flags["dust_sat_per_kvb"] = None
    flags["minfeerate_sat_vb"] = None
    flags["bytespersigop"] = 0
    flags["datacarriercost"] = 0
    flags["permitbarepubkey"] = True
    flags["permitbaremultisig"] = True
    flags["permitbaredatacarrier"] = True
    flags["permitbareanchor"] = True
    flags.update(turn_on)
    if shape_id == "dust-output":
        rate = _sat_vb(sat_vb)
        if rate is None or rate <= 0:
            raise ValueError("set the dial above the current dust line")
        flags["dust_sat_per_kvb"] = int(round(rate * 1000))
        flags["dust_sift"] = True
        flags["permitephemeral"] = rules.get("permitephemeral") is True
    elif shape_id == "min-fee":
        rate = _sat_vb(sat_vb)
        if rate is None or rate <= 0:
            raise ValueError("set the dial above the current minimum fee")
        flags["minfeerate_sat_vb"] = rate
        flags["minfee_sift"] = True
    proposal = proposal or {}
    # These numbers used to live in Options. A preview of one shape must not
    # invent them, or the size and sigop checks mark the sample first.
    shared = {"datacarriersize", "datacarriercost", "bytespersigop", "maxtxlegacysigops"}
    for spec in SLIDERS.get(shape_id, ()):
        key = spec["key"]
        if key in shared and key not in rules and key not in proposal:
            continue
        value = _whole(proposal.get(key), rules.get(key), spec["default"])
        if key == "datacarriersize" and value <= 0:
            flags.pop(key, None)
            continue
        flags[key] = value
    rule = LIVE_RULE.get(shape_id) or ""
    if rule.startswith("reject"):
        flags[rule] = True
    return flags, reason


def _whole(proposed, saved, default: int) -> int:
    for value in (proposed, saved, default):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        number = int(value)
        if number > 0:
            return number
    return default


_MEMPOOL: dict[str, tuple[float, dict, dict]] = {}
_BLOCK: dict[str, tuple[float, dict]] = {}
_POSSIBLE: dict[str, list[str]] = {}
BLOCK_WEIGHT = 4_000_000


def _config_for_log(log_path: Path) -> dict:
    name = Path(log_path).name
    filename = "config.seed.json" if "seed" in name else "config.json"
    path = _base() / filename
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or not data.get("rpc_url"):
        raise ValueError("this node's connection is not configured")
    return data


def _spam_shape_ids() -> list[str]:
    """Spam shapes the checker can run, including ones this box has turned off."""
    seen: list[str] = []
    for shape_id in PREVIEW:
        if shape_id in seen or shape_id in ("dust-output", "min-fee"):
            continue
        rule = LIVE_RULE.get(shape_id) or ""
        if rule.startswith("whitelist"):
            continue
        seen.append(shape_id)
    return seen


def possible_spam_ids(raw: bytes, fee: int, weight: int, sigops: int | None, rules: dict) -> list[str]:
    """Shape ids that would mark this transaction if that shape were on."""
    from spamcore import tx_reject_reason
    hits = []
    for shape_id in _spam_shape_ids():
        try:
            flags, _reason = preview_flags(rules, shape_id, None)
            got = tx_reject_reason(raw, flags, fee=fee, weight=weight, sigops=sigops)
        except Exception:
            continue
        if got:
            hits.append(shape_id)
    return hits


def _saved_rules(log_path: Path) -> dict:
    name = Path(log_path).name
    filename = "rules.seed.json" if "seed" in name else "rules.json"
    try:
        data = json.loads((_base() / filename).read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _annotate_possible(rows: list[dict], transactions: list, rules: dict) -> None:
    raws: dict[str, str] = {}
    sigops: dict[str, int] = {}
    for tx in transactions or []:
        if not isinstance(tx, dict):
            continue
        txid = str(tx.get("txid") or "")
        data = tx.get("data")
        if len(txid) < 16 or not isinstance(data, str):
            continue
        raws[txid] = data
        if isinstance(tx.get("sigops"), int):
            sigops[txid] = tx["sigops"]
    for row in rows:
        raw_hex = raws.get(row["id"])
        if not raw_hex:
            continue
        cached = _POSSIBLE.get(row["id"])
        if cached is None:
            try:
                raw = bytes.fromhex(raw_hex)
            except ValueError:
                cached = []
            else:
                fee = int(round(float(row["r"]) * row["w"] / 4))
                cached = possible_spam_ids(raw, fee, int(row["w"]), sigops.get(row["id"]), rules)
            if len(_POSSIBLE) > 20000:
                _POSSIBLE.clear()
            _POSSIBLE[row["id"]] = cached
        if cached:
            row["possible"] = cached


def _block_rows(transactions: list) -> tuple[list[dict], int]:
    """Weight and fee rate for each template transaction. The coinbase is not included."""
    rows = []
    total = 0
    for tx in transactions:
        if not isinstance(tx, dict):
            continue
        weight = int(tx.get("weight") or 0)
        txid = str(tx.get("txid") or "")
        if weight <= 0 or len(txid) < 16:
            continue
        fee = int(tx.get("fee") or 0)
        vb = weight / 4
        rows.append({"id": txid, "w": weight, "r": round(fee / vb, 2) if vb else 0})
        total += weight
    return rows, total


def _rows_from_mempool(verbose: dict) -> tuple[list[dict], int]:
    """A fee-sorted fill when the node will not build a template."""
    ranked = []
    for txid, entry in verbose.items():
        if not isinstance(entry, dict):
            continue
        fees = entry.get("fees") if isinstance(entry.get("fees"), dict) else {}
        modified = fees.get("modified")
        base = fees.get("base", entry.get("fee"))
        fee_btc = modified if isinstance(modified, (int, float)) else base
        try:
            fee_sat = int(round(float(fee_btc) * 100_000_000))
        except (TypeError, ValueError):
            continue
        weight = int(entry.get("weight") or 0)
        if weight <= 0:
            vsize = int(entry.get("vsize") or 0)
            weight = vsize * 4
        if weight <= 0 or len(str(txid)) < 16:
            continue
        vb = weight / 4
        ranked.append({"id": str(txid), "w": weight, "r": round(fee_sat / vb, 2) if vb else 0})
    ranked.sort(key=lambda row: row["r"], reverse=True)
    kept = []
    total = 0
    for row in ranked:
        if total + row["w"] > BLOCK_WEIGHT:
            continue
        kept.append(row)
        total += row["w"]
    return kept, total


_TAGS: dict[str, tuple[int, dict[str, dict]]] = {}


def tx_tags(log_path: Path) -> dict[str, dict]:
    """Latest spam or whitelist mark for each txid, read onward from the last pass."""
    path = Path(log_path)
    key = str(path)
    offset, tags = _TAGS.get(key, (0, {}))
    tags = dict(tags)
    try:
        size = path.stat().st_size
    except OSError:
        return tags
    if size < offset:
        offset, tags = 0, {}
    try:
        with path.open("r", errors="replace") as handle:
            handle.seek(offset)
            chunk = handle.read()
            offset = handle.tell()
    except OSError:
        return tags
    for line in chunk.splitlines():
        body = _MARK_STAMP.sub("", line.strip())
        if body.startswith("marked "):
            rest = body[len("marked "):]
            txid, _, tail = rest.partition(" ")
            reason, sep, _delta = tail.rpartition(" delta=")
            if not sep:
                reason = tail
            if len(txid) == 64:
                shapes = [reason.strip()] if reason.strip() else []
                tags[txid] = {"kind": "spam", "shapes": shapes}
        elif body.startswith("whitelist ") and " delta=" in body:
            parts = body.split()
            if len(parts) >= 2 and len(parts[1]) == 64:
                prior = tags.get(parts[1]) or {}
                tags[parts[1]] = {"kind": "whitelist", "shapes": prior.get("shapes") or []}
    _TAGS[key] = (offset, tags)
    return tags


def _blocked_rows(node, txids: list[str], tags: dict[str, dict]) -> list[dict]:
    if not txids:
        return []
    found = node.batch([("getmempoolentry", [txid]) for txid in txids])
    rows = []
    for txid, entry in zip(txids, found):
        if not isinstance(entry, dict):
            continue
        weight = int(entry.get("weight") or 0)
        if weight <= 0:
            continue
        fees = entry.get("fees") if isinstance(entry.get("fees"), dict) else {}
        fee_btc = fees.get("base", entry.get("fee"))
        try:
            fee_sat = int(round(float(fee_btc) * 100_000_000))
        except (TypeError, ValueError):
            fee_sat = 0
        vb = weight / 4
        tag = tags.get(txid) or {}
        rows.append({
            "id": txid,
            "w": weight,
            "r": round(fee_sat / vb, 2) if vb else 0,
            "mark": "spam",
            "shapes": tag.get("shapes") or [],
        })
    return rows


def next_block(log_path: Path) -> dict:
    """Transactions the node would put in the next block, for the bucket picture."""
    key = Path(log_path).name
    now = time.monotonic()
    cached = _BLOCK.get(key)
    if cached and now - cached[0] < 8 and not cached[1].get("error"):
        return cached[1]
    import sidecar
    template: dict = {}
    try:
        node = sidecar.Node(_config_for_log(log_path))
        template = {}
        last_error = None
        for rules in (["segwit", "blake2b"], ["segwit"]):
            try:
                template = node.call("getblocktemplate", [{"rules": rules}]) or {}
                last_error = None
                break
            except Exception as exc:
                last_error = exc
        if last_error is not None:
            raise last_error
        rows, total = _block_rows(template.get("transactions") or [])
        try:
            cap = int(template.get("weightlimit") or 0)
        except (TypeError, ValueError):
            cap = 0
        if cap <= 0:
            cap = BLOCK_WEIGHT
        source = "template"
    except Exception:
        try:
            node = sidecar.Node(_config_for_log(log_path))
            verbose = node.call("getrawmempool", [True]) or {}
            if not isinstance(verbose, dict):
                verbose = {}
            rows, total = _rows_from_mempool(verbose)
            source = "mempool"
            cap = BLOCK_WEIGHT
        except Exception as exc:
            return {"error": str(exc), "txs": [], "blocked": [], "n": 0, "weight": 0, "cap": BLOCK_WEIGHT}
    tags = tx_tags(log_path)
    present = set()
    for row in rows:
        present.add(row["id"])
        tag = tags.get(row["id"])
        if not tag:
            continue
        row["mark"] = tag["kind"]
        row["shapes"] = tag["shapes"]
    if template:
        _annotate_possible(rows, template.get("transactions") or [], _saved_rules(log_path))
    blocked_ids = []
    for txid, tag in reversed(list(tags.items())):
        if tag.get("kind") != "spam" or txid in present:
            continue
        blocked_ids.append(txid)
        if len(blocked_ids) >= 180:
            break
    try:
        blocked = _blocked_rows(node, blocked_ids, tags)
    except Exception:
        blocked = []
    height = None
    raw_height = template.get("height") if isinstance(template, dict) else None
    try:
        if raw_height is not None:
            height = int(raw_height)
    except (TypeError, ValueError):
        height = None
    if not height:
        try:
            height = int(node.call("getblockcount", [])) + 1
        except Exception:
            height = None
    view = {
        "n": len(rows),
        "weight": total,
        "cap": cap,
        "source": source,
        "height": height,
        "txs": rows,
        "blocked": blocked,
        "blocked_n": len(blocked),
        "blocked_weight": sum(row["w"] for row in blocked),
    }
    _BLOCK[key] = (now, view)
    return view


def _mempool(log_path: Path) -> tuple[dict, dict]:
    """Verbose mempool entries and raw transactions, reused for a minute."""
    key = Path(log_path).name
    now = time.monotonic()
    cached = _MEMPOOL.get(key)
    if cached and now - cached[0] < 60:
        return cached[1], cached[2]
    import sidecar
    node = sidecar.Node(_config_for_log(log_path))
    verbose = node.call("getrawmempool", [True]) or {}
    if not isinstance(verbose, dict):
        verbose = {}
    raws: dict[str, str] = {}
    txids = list(verbose)
    for start in range(0, len(txids), 150):
        chunk = txids[start:start + 150]
        got = node.batch([("getrawtransaction", [txid]) for txid in chunk])
        for txid, raw in zip(chunk, got):
            if isinstance(raw, str):
                raws[txid] = raw
    _MEMPOOL[key] = (now, verbose, raws)
    return verbose, raws


def _spent_scripts(log_path: Path, raw: bytes, cache: dict, node_box: dict) -> list[bytes] | None:
    """Parent output scripts for a one-output OP_RETURN. Other transactions are not looked up."""
    from spamcore import prevout_scripts, single_opreturn
    if not single_opreturn(raw):
        return None
    if node_box.get("node") is None:
        import sidecar
        node_box["node"] = sidecar.Node(_config_for_log(log_path))

    def fetch(txid: str) -> str | None:
        if txid not in cache:
            got = node_box["node"].call("getrawtransaction", [txid])
            cache[txid] = got if isinstance(got, str) else None
        return cache[txid]

    return prevout_scripts(raw, fetch)


def _saved_dial(rules: dict, shape_id: str) -> float | None:
    """Dust or minimum-fee line already stored in the rules, in sat/vB."""
    if shape_id == "dust-output":
        stored = rules.get("dust_sat_per_kvb")
        if isinstance(stored, bool) or not isinstance(stored, (int, float)) or stored <= 0:
            return None
        return float(stored) / 1000
    if shape_id == "min-fee":
        stored = rules.get("minfeerate_sat_vb")
        if isinstance(stored, bool) or not isinstance(stored, (int, float)) or stored <= 0:
            return None
        return float(stored)
    return None


def apply_trial(rules: dict, trial) -> tuple[dict, float | None]:
    """One-call overlay. The rules file is not written, so a node line the page refuses can be tried."""
    if trial is None:
        return rules, None
    if not isinstance(trial, dict):
        raise ValueError("trial must be an object")
    overlay = trial.get("rules")
    applied = rules
    if overlay is not None:
        if not isinstance(overlay, dict):
            raise ValueError("trial rules must be an object")
        applied = dict(rules)
        applied.update(overlay)
    sat = trial.get("sat_vb")
    if sat is None:
        return applied, None
    try:
        rate = float(sat)
    except (TypeError, ValueError) as exc:
        raise ValueError("trial sat/vB must be a number") from exc
    if rate <= 0:
        raise ValueError("trial sat/vB must be above zero")
    return applied, rate


def _btc_to_sat(value) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(round(float(value) * 100_000_000))
    except (TypeError, ValueError):
        return None


def _entry_facts(entry: dict | None) -> dict:
    """Fee, weight, and sigops from one mempool entry. The modified fee is not used."""
    if not isinstance(entry, dict):
        return {"fee": None, "weight": None, "sigops": None}
    weight = entry.get("weight")
    sigops = entry.get("sigops")
    return {
        "fee": _btc_to_sat((entry.get("fees") or {}).get("base")),
        "weight": weight if isinstance(weight, int) else None,
        "sigops": sigops if isinstance(sigops, int) else None,
    }


def _base_package(node, txid: str, entry: dict, own_fee: int) -> tuple[int | None, int | None]:
    """Descendant package from base fees. The modified descendant fee includes this sidecar's mark."""
    count = entry.get("descendantcount") or 0
    vsize = entry.get("descendantsize")
    if not isinstance(count, int) or count <= 1 or not isinstance(vsize, int) or vsize <= 0:
        return None, None
    try:
        kids = node.call("getmempooldescendants", [txid, True])
    except RuntimeError:
        return None, None
    if not isinstance(kids, dict):
        return None, None
    total = own_fee
    for row in kids.values():
        if not isinstance(row, dict):
            return None, None
        fee = _btc_to_sat((row.get("fees") or {}).get("base"))
        if fee is None:
            return None, None
        total += fee
    return total, vsize


def _parent_hex(node, txid: str) -> str | None:
    try:
        got = node.call("getrawtransaction", [txid])
    except RuntimeError:
        return None
    return got if isinstance(got, str) and got else None


def _marked_ancestor(node, txid: str, raw: bytes, rules: dict) -> dict | None:
    """A mempool ancestor this node would mark. Direct parents come first."""
    ordered = []
    for prev, _vout in spamcore.tx_input_outpoints(raw) or []:
        ordered.append(prev[::-1].hex())
    try:
        more = node.call("getmempoolancestors", [txid, False]) or []
    except RuntimeError:
        more = []
    for item in more:
        if isinstance(item, str):
            ordered.append(item)
    seen = []
    for parent in ordered:
        if not parent or parent == txid or parent in seen:
            continue
        seen.append(parent)
        try:
            entry = node.call("getmempoolentry", [parent])
        except RuntimeError:
            continue
        if not isinstance(entry, dict):
            continue
        try:
            parent_hex = node.call("getrawtransaction", [parent])
        except RuntimeError:
            continue
        if not isinstance(parent_hex, str):
            continue
        try:
            parent_raw = bytes.fromhex(parent_hex)
        except ValueError:
            continue
        facts = _entry_facts(entry)
        reason = spamcore.tx_reject_reason(
            parent_raw, rules, fee=facts["fee"], weight=facts["weight"], sigops=facts["sigops"],
        )
        if not reason:
            continue
        return {
            "txid": parent,
            "reason": reason,
            "why": spamcore.match_why(
                parent_raw, reason, rules, fee=facts["fee"], weight=facts["weight"], sigops=facts["sigops"],
            ),
        }
    return None


def explain_from_node(node, txid: str, rules: dict, trial=None) -> dict:
    """Explain a txid. Mempool fee, weight, and package are included when the node still has the transaction."""
    txid = str(txid or "").strip()
    if not txid:
        raise ValueError("give a raw transaction or a txid")
    decoded = None
    try:
        got = node.call("getrawtransaction", [txid, True])
    except RuntimeError:
        got = None
    if isinstance(got, dict) and isinstance(got.get("hex"), str):
        decoded = got
        raw_hex = got["hex"]
    else:
        try:
            fetched = node.call("getrawtransaction", [txid])
        except RuntimeError as exc:
            raise ValueError("transaction was not found") from exc
        if not isinstance(fetched, str):
            raise ValueError("transaction was not found")
        raw_hex = fetched
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise ValueError("raw transaction is not hex") from exc
    try:
        found = node.call("getmempoolentry", [txid])
    except RuntimeError:
        found = None
    entry = found if isinstance(found, dict) else None
    facts = _entry_facts(entry)
    package_fee, package_vsize = (None, None)
    if entry is not None and facts["fee"] is not None:
        package_fee, package_vsize = _base_package(node, txid, entry, facts["fee"])
    if facts["weight"] is None and isinstance(decoded, dict) and isinstance(decoded.get("weight"), int):
        facts["weight"] = decoded["weight"]
    if facts["fee"] is None and isinstance(decoded, dict):
        verbose_fee = _btc_to_sat(decoded.get("fee"))
        if verbose_fee is not None:
            facts["fee"] = verbose_fee
    prevouts = spamcore.prevout_scripts(raw, lambda parent: _parent_hex(node, parent)) if spamcore.single_opreturn(raw) else None
    applied, sat_vb = apply_trial(rules, trial)
    traced = explain_tx(
        raw, applied, fee=facts["fee"], weight=facts["weight"], sigops=facts["sigops"],
        package_fee_sat=package_fee, package_vsize=package_vsize,
        prevouts=prevouts, sat_vb=sat_vb,
    )
    traced["in_mempool"] = entry is not None
    traced["fee_sat"] = facts["fee"]
    traced["weight"] = facts["weight"]
    traced["sigops"] = facts["sigops"]
    traced["package_fee_sat"] = package_fee
    traced["package_vsize"] = package_vsize
    if traced["decision"] == "allow" and traced["spam_reason"] is None:
        parent = _marked_ancestor(node, txid, raw, applied)
        if parent:
            traced["child_of"] = parent
            traced["decision"] = "mark"
            traced["decided_by"] = f"child of {parent['reason']}"
            traced["decision_why"] = f"parent {parent['txid']} is {parent['reason']}"
    if trial:
        traced["trial"] = True
    return traced


def explain_tx(
    raw: bytes, rules: dict, *, fee: int | None = None, weight: int | None = None,
    sigops: int | None = None, package_fee_sat: int | None = None,
    package_vsize: int | None = None, prevouts: list[bytes] | None = None,
    sat_vb: float | None = None,
) -> dict:
    """Trace for one transaction. A spam shape and a whitelist pass can both be true."""
    from spamcore import tx_is_ark_whitelist, tx_reject_reason
    call = dict(fee=fee, weight=weight, sigops=sigops, package_fee_sat=package_fee_sat, package_vsize=package_vsize, prevouts=prevouts)
    shapes = []
    for shape_id, (reason, _turn) in PREVIEW.items():
        dial = sat_vb if sat_vb is not None else _saved_dial(rules, shape_id)
        try:
            flags, _why = preview_flags(rules, shape_id, dial)
        except ValueError:
            continue
        got = tx_reject_reason(raw, flags, **call)
        if got == reason:
            shapes.append({
                "id": shape_id,
                "reason": got,
                "why": spamcore.match_why(raw, got, flags, fee=fee, weight=weight, sigops=sigops),
            })
    quiet = dict(rules)
    whitelist_on = []
    for key, value in list(quiet.items()):
        if key.startswith("whitelist_") and value is True:
            quiet[key] = False
            whitelist_on.append(key)
    spam = tx_reject_reason(raw, quiet, **call)
    final = tx_reject_reason(raw, rules, **call)
    whitelists = []
    if tx_is_ark_whitelist(raw, rules, fee):
        whitelists.append({"id": "whitelist_ark_zero_anchor", "cleared": spam})
    for key in whitelist_on:
        trial = dict(quiet)
        trial[key] = True
        after = tx_reject_reason(raw, trial, **call)
        if spam and after != spam:
            whitelists.append({"id": key, "cleared": spam})
    if spam and final is None and whitelists:
        decision, decided_by = "allow", whitelists[0]["id"]
        decision_why = None
    elif final:
        decision, decided_by = "mark", final
        decision_why = spamcore.match_why(raw, final, rules, fee=fee, weight=weight, sigops=sigops)
    else:
        decision, decided_by = "allow", None
        decision_why = None
    slug_of = {}
    for slug, rule in LIVE_RULE.items():
        slug_of.setdefault(rule, slug)
    whitelist_shapes = []
    if tx_is_ark_whitelist(raw, rules, fee) and "ark-exit" not in whitelist_shapes:
        whitelist_shapes.append("ark-exit")
    if spam:
        for slug, rule in LIVE_RULE.items():
            if not str(rule).startswith("whitelist") or slug in whitelist_shapes:
                continue
            trial = dict(quiet)
            trial[rule] = True
            after = tx_reject_reason(raw, trial, **call)
            if after != spam:
                whitelist_shapes.append(slug)
    for item in whitelists:
        slug = slug_of.get(item["id"], item["id"])
        if slug not in whitelist_shapes:
            whitelist_shapes.append(slug)
    return {
        "shapes": shapes,
        "whitelists": whitelists,
        "whitelist_shapes": whitelist_shapes,
        "spam_reason": spam,
        "decision": decision,
        "decided_by": decided_by,
        "decision_why": decision_why,
    }


def preview_mempool(log_path: Path, rules: dict, shape_id: str, sat_vb: float | None, proposal: dict | None = None) -> dict:
    """Transactions this check would block, or a whitelist would put back. Nothing is marked."""
    shape_id = slug_of(shape_id)
    if (LIVE_RULE.get(shape_id) or "").startswith("whitelist"):
        return _bring_back(log_path, rules, shape_id, proposal)
    flags, reason = preview_flags(rules, shape_id, sat_vb, proposal)
    from spamcore import package_from_entry, tx_is_ark_whitelist, tx_reject_reason
    entries, raws = _mempool(log_path)
    parents: dict[str, str | None] = {}
    node_box: dict = {}
    need_parents = spamcore.wants_prevouts(flags)
    hits = []
    for txid, entry in entries.items():
        raw_hex = raws.get(txid)
        if not isinstance(entry, dict) or not isinstance(raw_hex, str):
            continue
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError:
            continue
        fees = (entry.get("fees") or {}).get("base")
        fee_sat = int(round(float(fees) * 100_000_000)) if fees is not None else None
        weight = entry.get("weight")
        sigops = entry.get("sigops")
        if tx_is_ark_whitelist(raw, flags, fee_sat):
            continue
        package_fee, package_vsize = package_from_entry(entry)
        prevouts = _spent_scripts(log_path, raw, parents, node_box) if need_parents else None
        got = tx_reject_reason(
            raw, flags, fee=fee_sat,
            weight=int(weight) if isinstance(weight, int) else None,
            sigops=int(sigops) if isinstance(sigops, int) else None,
            package_fee_sat=package_fee, package_vsize=package_vsize,
            prevouts=prevouts,
        )
        if got == reason:
            hits.append(txid)
    return {
        "count": len(hits),
        "txids": hits[:12],
        "more": max(0, len(hits) - 12),
        "mempool": len(entries),
        "reason": reason,
        "brought_back": False,
    }


def _silence(flags: dict, reason: str) -> dict | None:
    """Turn off the check that just matched, so the next call can find another."""
    nxt = dict(flags)
    flag = {
        "parasite": "rejectparasites",
        "runestone": "rejectrunestones",
        "fakeoutput": "rejectfakeoutputs",
        "fanout": "rejectfanout",
        "dustspray": "rejectdustspray",
        "opreturnstack": "rejectopreturnstack",
        "heavytapscript": "rejectheavytapscript",
        "opreturntext": "rejectopreturntext",
        "opreturndata": "rejectopreturndata",
        "swapmemo": "rejectswapmemo",
        "babylon": "rejectbabylon",
        "coredao": "rejectcoredao",
        "bareinscription": "rejectbareinscription",
        "bip47": "rejectbip47",
        "acme": "rejectacme",
        "stacks": "rejectstacks",
        "inscription": "rejectinscription",
        "manysigs": "rejectmanysigs",
        "deadbranch": "rejectdeadbranches",
        "bareenvelope": "rejectbareenvelopes",
        "fakemultisig": "rejectfakemultisig",
        "unverifiedkey": "sift_unverified_key",
    }.get(reason)
    if flag:
        nxt[flag] = False
        return nxt
    if reason == "token":
        for key in ("rejecttokenmessages", "rejectcounterparty", "rejectstamps", "rejecttokens"):
            nxt[key] = False
        return nxt
    if reason == "dust":
        nxt["dust_sift"] = False
        return nxt
    if reason == "minfeerate":
        nxt["minfee_sift"] = False
        return nxt
    if reason == "datacarrier":
        nxt["datacarrier"] = True
        return nxt
    if reason == "datacarriersize":
        nxt["datacarriersize"] = 10**9
        return nxt
    if reason == "scriptsize":
        nxt["maxscriptsize"] = 10**9
        return nxt
    if reason == "legacysigops":
        nxt["maxtxlegacysigops"] = 10**9
        return nxt
    if reason == "baredatacarrier":
        nxt["permitbaredatacarrier"] = True
        return nxt
    if reason == "bareanchor":
        nxt["permitbareanchor"] = True
        return nxt
    if reason == "bytespersigop":
        nxt["bytespersigop"] = 0
        return nxt
    if reason == "datacarriercost":
        nxt["datacarriercost"] = 0
        return nxt
    return None


def _all_reasons(raw: bytes, flags: dict, **kwargs) -> list[str]:
    from spamcore import tx_reject_reason
    found = []
    current = dict(flags)
    for _ in range(12):
        reason = tx_reject_reason(raw, current, **kwargs)
        if not reason or reason in found:
            break
        found.append(reason)
        nxt = _silence(current, reason)
        if nxt is None:
            break
        current = nxt
    return found


def _bring_back(log_path: Path, rules: dict, shape_id: str, proposal: dict | None) -> dict:
    """Split transactions this whitelist fully saves from ones another rule still blocks."""
    shape_id = slug_of(shape_id)
    key = LIVE_RULE.get(shape_id) or ""
    if not key:
        raise ValueError("this whitelist is not checked against the mempool yet")
    proposal = proposal or {}
    off = dict(rules)
    on = dict(rules)
    off[key] = False
    on[key] = True
    for spec in SLIDERS.get(shape_id, ()):
        value = _whole(proposal.get(spec["key"]), rules.get(spec["key"]), spec["default"])
        off[spec["key"]] = value
        on[spec["key"]] = value
    if shape_id == "package-paid" and rules.get("minfee_sift") is not True:
        # The fee switch is off, so measure the whitelist against its own line.
        off["minfee_sift"] = True
        on["minfee_sift"] = True
        off["minfeerate_sat_vb"] = on["package_paid_sat_vb"]
        on["minfeerate_sat_vb"] = on["package_paid_sat_vb"]
    from spamcore import package_from_entry
    entries, raws = _mempool(log_path)
    parents: dict[str, str | None] = {}
    node_box: dict = {}
    need_parents = shape_id in ("lightning-anchor-sweep", "p2a-sweep", "legacy-p2sh-multisig") or spamcore.wants_prevouts(on)
    only = []
    also = []
    cleared_names = []
    for txid, entry in entries.items():
        raw_hex = raws.get(txid)
        if not isinstance(entry, dict) or not isinstance(raw_hex, str):
            continue
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError:
            continue
        fees = (entry.get("fees") or {}).get("base")
        fee_sat = int(round(float(fees) * 100_000_000)) if fees is not None else None
        weight = entry.get("weight")
        sigops = entry.get("sigops")
        package_fee, package_vsize = package_from_entry(entry)
        kwargs = {
            "fee": fee_sat,
            "weight": int(weight) if isinstance(weight, int) else None,
            "sigops": int(sigops) if isinstance(sigops, int) else None,
            "package_fee_sat": package_fee,
            "package_vsize": package_vsize,
            "prevouts": _spent_scripts(log_path, raw, parents, node_box) if need_parents else None,
        }
        before = _all_reasons(raw, off, **kwargs)
        after = _all_reasons(raw, on, **kwargs)
        cleared = [reason for reason in before if reason not in after]
        if not cleared:
            continue
        if after:
            also.append({"txid": txid, "cleared": cleared, "remains": after})
        else:
            only.append(txid)
            for reason in cleared:
                if reason not in cleared_names:
                    cleared_names.append(reason)
    return {
        "count": len(only),
        "txids": only[:12],
        "more": max(0, len(only) - 12),
        "also_count": len(also),
        "also": also[:12],
        "also_more": max(0, len(also) - 12),
        "cleared": cleared_names,
        "mempool": len(entries),
        "reason": key,
        "brought_back": True,
    }


def _conf_for(shape_id: str, node: dict) -> list[dict]:
    shape_id = slug_of(shape_id)
    if shape_id == "min-fee":
        rows = []
        if node.get("mintx_line"):
            rows.append({"line": node["mintx_line"], "note": "minimum fee to include a transaction in a block"})
        if node.get("relay_line"):
            rows.append({"line": node["relay_line"], "note": "minimum fee to relay"})
        return rows
    key = CONF_KEY.get(shape_id)
    if not key:
        return []
    if key == "dustrelayfee":
        line = node.get("dust_line") or ""
        return [{"line": line, "note": "dust line"}] if line else []
    raw = (node.get("lines") or {}).get(key)
    if raw is None:
        return []
    return [{"line": f"{key}={raw}", "note": "Knots default is on" if _conf_on(raw) else "this node has it off"}]


def _control(row: dict, rules: dict, node: dict) -> tuple:
    shape_id = row.get("slug") or row["id"]
    if shape_id == "dust-output":
        current = _sat_vb(rules.get("dust_sat_per_kvb"))
        current_vb = None if current is None else current / 1000
        node_vb = node.get("dust_sat_vb")
        floor = current_vb if current_vb is not None else node_vb
        return "raise", rules.get("dust_sift") is not False, current_vb, floor, node_vb, DUST_DEFAULT_SAT_VB
    if shape_id == "min-fee":
        current = _sat_vb(rules.get("minfeerate_sat_vb"))
        node_vb = node.get("mintx_sat_vb")
        floor = current if current is not None else node_vb
        return "raise", rules.get("minfee_sift") is True, current, floor, node_vb, MINFEE_DEFAULT_SAT_VB
    key = row.get("rule") or ""
    if not key:
        return "none", False, None, None, None, None
    active = rule_is_on(rules, key)
    cover = LOCKED_BY_NODE.get(shape_id)
    if cover and active and node.get(cover) is True:
        return "locked", True, None, None, None, None
    return "bool", active, None, None, None, None


def _above(new: float, floor: float | None, what: str) -> None:
    if floor is None:
        raise ValueError(f"this node's {what} is not loaded")
    if not new > floor:
        raise ValueError(f"{what} can only be raised above {floor:g} sat/vB")


def change_shape(rules: dict, shape_id: str, change: dict, node: dict) -> dict:
    """Return updated rules. Refuse turning off a Knots default, or lowering a fee."""
    if not isinstance(change, dict):
        raise ValueError("change must be an object")
    shape_id = slug_of(shape_id)
    updated = dict(rules)
    sliders = change.get("sliders")
    allowed_sliders = {spec["key"] for spec in SLIDERS.get(shape_id, ())}
    if isinstance(sliders, dict) and allowed_sliders:
        for spec in SLIDERS.get(shape_id, ()):
            key = spec["key"]
            if key not in sliders:
                continue
            raw = sliders[key]
            if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                continue
            value = int(raw)
            value = max(int(spec["min"]), min(int(spec["max"]), value))
            updated[key] = value
        if "active" not in change and "sat_vb" not in change and not isinstance(change.get("options"), dict):
            return updated
    options = change.get("options")
    if isinstance(options, dict):
        allowed = set(EXTRA_KEYS.get(shape_id, ()))
        if not allowed:
            raise ValueError("this shape has no other settings")
        refused = [key for key in options if key not in allowed]
        if refused:
            raise ValueError("that setting is not on this shape")
        updated.update(options)
        if "active" not in change and "sat_vb" not in change:
            return updated
    if shape_id == "dust-output" and isinstance(change.get("active"), bool) and "sat_vb" not in change:
        updated["dust_sift"] = change["active"]
        return updated
    if shape_id == "min-fee" and isinstance(change.get("active"), bool):
        updated["minfee_sift"] = change["active"]
        if "sat_vb" not in change:
            return updated
    if shape_id == "dust-output":
        sat_vb = _sat_vb(change.get("sat_vb"))
        if sat_vb is None or sat_vb <= 0:
            raise ValueError("enter a dust line above the current value, in sat/vB")
        current = _sat_vb(rules.get("dust_sat_per_kvb"))
        floor = None if current is None else current / 1000
        if floor is None:
            floor = node.get("dust_sat_vb")
        _above(sat_vb, floor, "dust")
        stored = int(round(sat_vb * 1000))
        if current is not None and stored <= current:
            raise ValueError(f"dust can only be raised above {floor:g} sat/vB")
        updated["dust_sat_per_kvb"] = stored
        return updated
    if shape_id == "min-fee":
        sat_vb = _sat_vb(change.get("sat_vb"))
        if sat_vb is None or sat_vb <= 0:
            raise ValueError("enter a minimum fee above the current value, in sat/vB")
        current = _sat_vb(rules.get("minfeerate_sat_vb"))
        floor = current if current is not None else node.get("mintx_sat_vb")
        _above(sat_vb, floor, "the minimum fee")
        updated["minfeerate_sat_vb"] = sat_vb
        return updated
    key = LIVE_RULE.get(shape_id)
    if not key or key == "dust_sat_per_kvb":
        raise ValueError("this shape has no on/off switch")
    active = change.get("active")
    if not isinstance(active, bool):
        raise ValueError("active must be true or false")
    cover = LOCKED_BY_NODE.get(shape_id)
    if active is False and cover and rule_is_on(rules, key) and node.get(cover) is True:
        raise ValueError("Knots already has this on. Sift cannot turn it off.")
    updated[key] = active
    if active is True and shape_id in ("opreturn-text", "opreturn-data"):
        size = updated.get("datacarriersize")
        if isinstance(size, bool) or not isinstance(size, (int, float)) or int(size) == 0:
            updated["datacarriersize"] = 42
    return updated


def shape_row(shape: dict, rules: dict) -> dict:
    slug = shape.get("slug") or shape.get("id") or ""
    key = LIVE_RULE.get(slug) or ""
    return {
        "id": shape.get("id") or slug,
        "slug": slug,
        "title": shape.get("title") or "",
        "kind": shape.get("kind") or "",
        "carry": shape.get("carry") or "",
        "from": shape.get("from") or "",
        "checker": slug if slug in spamcore.CHECKERS else "",
        "schema": shape.get("schema") if isinstance(shape.get("schema"), dict) else {},
        "note": shape.get("note") or "",
        "insert": shape.get("insert") or None,
        "live": bool(key) and rule_is_on(rules, key),
        "rule": key,
        "owner": "node" if key in NODE_RULES else "sidecar" if key else "",
        "transfer": shape.get("transfer") is not False,
    }


def load_peers(log_path: Path) -> tuple[dict, list[dict]]:
    path = log_path.with_suffix(".peers.json")
    if not path.is_file():
        return {}, []
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return {}, []
    if not isinstance(data, dict):
        return {}, []
    self_row = data.get("self") if isinstance(data.get("self"), dict) else {}
    peers = [row for row in data.get("peers") or [] if isinstance(row, dict)]
    return self_row, peers


def load_inbox(log_path: Path) -> dict:
    path = log_path.with_suffix(".inbox.json")
    if not path.is_file():
        return {"peers": []}
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return {"peers": []}
    peers = data.get("peers") if isinstance(data, dict) else None
    rows = []
    if isinstance(peers, dict):
        for listen, item in peers.items():
            if not isinstance(item, dict):
                continue
            shapes = item.get("shapes") if isinstance(item.get("shapes"), list) else []
            whitelist = item.get("whitelist") if isinstance(item.get("whitelist"), list) else []
            rows.append({
                "address": listen,
                "name": item.get("name") or "",
                "catalog": item.get("catalog"),
                "when": item.get("when") or "",
                "spam": sum(1 for row in shapes if isinstance(row, dict) and row.get("kind") == "spam"),
                "watch": sum(1 for row in shapes if isinstance(row, dict) and row.get("kind") == "watch"),
                "whitelist": len([row for row in whitelist if isinstance(row, dict)]),
                "packages": sum(1 for row in whitelist if isinstance(row, dict) and row.get("parent") and row.get("child")),
                "enabled": sum(1 for row in shapes + whitelist if isinstance(row, dict) and row.get("enabled") is True),
            })
    return {"peers": rows}


def view(shapes_path: Path, rules: dict, log_path: Path, sent_path: Path) -> dict:
    node = load_node_policy(log_path)
    catalog = load_shapes(shapes_path)
    whitelist, whitelist_titles, whitelist_ids = whitelist_cards(catalog, rules)
    rows = [shape_row(shape, rules) for shape in catalog]
    datacarrier_off = rules.get("datacarrier") is False
    self_row, peers = load_peers(log_path)
    received = load_inbox(log_path)
    package_in, package_out = load_package_counts(log_path)
    stopped = stopped_from_log(log_path)
    counts = load_counts(log_path, stopped["total"], peers)
    return {
        "spam": spam_cards(catalog, rules, node, whitelist_titles, whitelist_ids),
        "whitelist": whitelist,
        "watch": [row for row in rows if row["kind"] == "watch"],
        "datacarrier_off": datacarrier_off,
        "self": self_row,
        "peers": peers,
        "manual_peers": manual_peers(log_path),
        "local": read_local(),
        "conf": __import__("settings").bitcoin_conf_lines(rules),
        "received": received,
        "peers_note": "Listening for a versioned hello. No other sidecar has answered yet.",
        "package_in": package_in,
        "package_out": package_out,
        "sent": load_package_rows(log_path, "sent") or load_sent(sent_path),
        "received_packages": load_package_rows(log_path, "received"),
        "sent_note": "Every package body that has moved since this list started. It is not the mempool, and a row stays after the transactions confirm. Sent is the second number: a peer asked for that hash and this sidecar handed over the body.",
        "stopped": stopped,
        "counts": counts,
    }


def _base() -> Path:
    """State directory. SIFT_DIR is the StartOS data disk. Unset keeps files beside this code."""
    state = os.environ.get("SIFT_DIR", "").strip()
    if state:
        return Path(state)
    return Path(__file__).resolve().parent


def published_from_config() -> dict:
    """Name and address from config.json, for the settings form before a save."""
    out = {"name": "", "publish_host": "", "publish_port": ""}
    try:
        cfg = json.loads((_base() / "config.json").read_text())
    except (OSError, json.JSONDecodeError):
        return out
    if not isinstance(cfg, dict):
        return out
    if isinstance(cfg.get("name"), str):
        out["name"] = cfg["name"].strip()[:40]
    from hello import shareable_address, split_addr
    announce = str(cfg.get("announce") or "")
    parsed = split_addr(announce)
    if parsed and shareable_address(announce):
        out["publish_host"] = parsed[0]
        out["publish_port"] = parsed[1]
    return out


def clean_name(value) -> str:
    text = str(value or "").strip()
    if not text or len(text) > 40 or any(ch.isspace() for ch in text):
        raise ValueError("Name must be 1 to 40 characters with no spaces")
    return text


def clean_published(host, port) -> tuple[str, int]:
    from hello import shareable_address
    text = str(host or "").strip()
    try:
        number = int(port)
    except (TypeError, ValueError):
        raise ValueError("Published port must be a number")
    if not text or number < 1 or number > 65535:
        raise ValueError("Published address needs a host and a port from 1 to 65535")
    address = f"{text}:{number}"
    if not shareable_address(address):
        raise ValueError("Published address cannot be 0.0.0.0 or a loopback address. Other sidecars cannot dial those.")
    return text, number


def apply_local(current: dict, incoming: dict) -> dict:
    """Merge a settings save. A blank name or address is allowed.

    StartOS has no published name yet. Requiring one rejected the whole save,
    so Accept whitelist and Import shapes never reached the file.
    """
    if not isinstance(current, dict):
        current = {}
    for key in ("search_port_plus_2", "accept_packages", "import_received", "node_filter"):
        if isinstance(incoming.get(key), bool):
            current[key] = incoming[key]
    if "port_offset" in incoming:
        from hello import port_offset
        current["port_offset"] = port_offset(incoming.get("port_offset"))
    if "whitelist_delta_sats" in incoming:
        current["whitelist_delta_sats"] = clean_whitelist_delta(incoming.get("whitelist_delta_sats"))
    if "name" in incoming:
        text = str(incoming.get("name") or "").strip()
        if text:
            current["name"] = clean_name(text)
        else:
            current.pop("name", None)
    if "publish_host" in incoming or "publish_port" in incoming:
        host = str(incoming.get("publish_host") or "").strip()
        port = incoming.get("publish_port")
        port_blank = port is None or (isinstance(port, str) and not port.strip())
        if not host and port_blank:
            current.pop("publish_host", None)
            current.pop("publish_port", None)
        else:
            host, number = clean_published(host, port)
            current["publish_host"] = host
            current["publish_port"] = number
    if incoming.get("search_now") is True:
        current["search_now"] = True
    return current


def clean_whitelist_delta(value) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError("Whitelist priority must be a number of sats")
    if number < 0 or number > 1_000_000_000:
        raise ValueError("Whitelist priority must be from 0 to 1000000000 sats")
    return number


def reach_note(local: dict) -> str:
    """Warn when Accept whitelist or Import shapes is on and peers cannot find this box."""
    if not isinstance(local, dict):
        return ""
    if local.get("accept_packages") is not True and local.get("import_received") is not True:
        return ""
    name = str(local.get("name") or "").strip()
    host = str(local.get("publish_host") or "").strip()
    port = local.get("publish_port")
    port_text = "" if port in (None, "") else str(port).strip()
    from hello import shareable_address
    address = f"{host}:{port_text}" if host and port_text else ""
    parts = []
    if not name:
        parts.append("Set a name so other sidecars can see who this is.")
    if not shareable_address(address):
        parts.append("Set a published address they can dial. Without one they cannot find this box, so those switches have nobody to exchange with unless a peer already connects in.")
    return " ".join(parts)


def read_local() -> dict:
    defaults = {
        "search_port_plus_2": True,
        "accept_packages": False,
        "import_received": False,
        "port_offset": 4,
        "whitelist_delta_sats": 1000,
        "node_filter": True,
    }
    defaults.update(published_from_config())
    path = _base() / "sift-local.json"
    try:
        loaded = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        loaded = {}
    if not isinstance(loaded, dict):
        loaded = {}
    for key in ("search_port_plus_2", "accept_packages", "import_received", "node_filter"):
        if isinstance(loaded.get(key), bool):
            defaults[key] = loaded[key]
    from hello import port_offset
    defaults["port_offset"] = port_offset(loaded.get("port_offset", 4))
    if "whitelist_delta_sats" in loaded:
        try:
            defaults["whitelist_delta_sats"] = clean_whitelist_delta(loaded.get("whitelist_delta_sats"))
        except ValueError:
            pass
    if isinstance(loaded.get("name"), str) and loaded["name"].strip():
        defaults["name"] = loaded["name"].strip()[:40]
    if loaded.get("publish_host") and loaded.get("publish_port"):
        try:
            host, number = clean_published(loaded.get("publish_host"), loaded.get("publish_port"))
        except ValueError:
            pass
        else:
            defaults["publish_host"] = host
            defaults["publish_port"] = number
    defaults["reach_note"] = reach_note(defaults)
    return defaults


def manual_peers(log_path: Path) -> list[str]:
    name = "sidecar-seed.manual.json" if "seed" in Path(log_path).name else "sidecar.manual.json"
    path = _base() / name
    try:
        loaded = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(loaded, list):
        return []
    return [str(item) for item in loaded if isinstance(item, str)]


def clean_address(text: str) -> str:
    host, sep, port = str(text).strip().rpartition(":")
    if not sep or not host or not port.isdigit():
        raise ValueError("use host:port")
    number = int(port)
    if number < 1 or number > 65535:
        raise ValueError("port is out of range")
    return f"{host}:{number}"


def load_counts(log_path: Path, total_blocked: int, peers: list[dict]) -> dict:
    path = log_path.with_suffix(".status.json")
    data: dict = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text())
            if isinstance(loaded, dict):
                data = loaded
        except json.JSONDecodeError:
            data = {}
    return {
        "mempool": data.get("mempool"),
        "blocked": data.get("blocked"),
        "total_blocked": total_blocked,
        "whitelist": data.get("whitelist"),
        "whitelist_one": data.get("whitelist_one"),
        "whitelist_two": data.get("whitelist_two"),
        "peers_sent": sum(1 for row in peers if row.get("accept") is True),
    }
