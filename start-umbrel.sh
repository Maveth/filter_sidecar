#!/bin/sh
# Write /data/config.json from the Bitcoin app Umbrel selected, then start one role.
set -eu
python3 - << 'PY'
import json
import os
from pathlib import Path

data = Path("/data")
data.mkdir(parents=True, exist_ok=True)
rules = data / "rules.json"
example = Path("/opt/sift/rules.json.example")
if not rules.is_file():
    rules.write_text(example.read_text())
host = os.environ.get("APP_BITCOIN_NODE_IP", "").strip()
port = os.environ.get("APP_BITCOIN_RPC_PORT", "").strip() or "8332"
cfg = {
    "rpc_url": f"http://{host}:{port}" if host else "",
    "cookie_file": "",
    "rpc_user": os.environ.get("APP_BITCOIN_RPC_USER", ""),
    "rpc_password": os.environ.get("APP_BITCOIN_RPC_PASS", ""),
    "rules_file": "/data/rules.json",
    "shapes_file": "/opt/sift/shapes.json",
    "peers_file": "/data/sidecar.peers.json",
    "listen": "0.0.0.0:8337",
    "announce": os.environ.get("SIFT_ANNOUNCE", "").strip(),
    "name": os.environ.get("SIFT_NAME", "").strip() or "sift",
    "poll_seconds": 5,
    "fee_delta_sats": -1000000000000000,
    "dry_run": os.environ.get("SIFT_DRY_RUN", "").strip().lower() in {"1", "true", "yes", "on"},
}
conf = Path("/bitcoin/bitcoin.conf")
if conf.is_file():
    cfg["bitcoin_conf"] = str(conf)
path = data / "config.json"
path.write_text(json.dumps(cfg, indent=2) + "\n")
os.chmod(path, 0o600)
PY
role="${1:-sidecar}"
if [ "$role" = "page" ]; then
  port="${SIFT_PAGE_PORT:-8093}"
  exec python3 -u /opt/sift/ui.py /data/rules.json "$port" /data/sidecar.log 0.0.0.0
fi
touch /data/sidecar.log
exec python3 -u /opt/sift/sidecar.py /data/config.json
